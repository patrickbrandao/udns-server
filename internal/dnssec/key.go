package dnssec

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	// Supported DNSSEC algorithm numbers (specs/006, D-0059).
	AlgRSASHA256       uint8 = 8
	AlgRSASHA512       uint8 = 10
	AlgECDSAP256SHA256 uint8 = 13
	AlgECDSAP384SHA384 uint8 = 14
	AlgED25519         uint8 = 15
	AlgED448           uint8 = 16

	// Algorithm is the default algorithm (ECDSA P-256 with SHA-256, RFC 6605).
	Algorithm = AlgECDSAP256SHA256
	// SecretLen is the length of what PrivateKey.Secret returns for ECDSA P-256.
	SecretLen = 32

	// DS digest type numbers (RFC 4509, RFC 6605).
	DigestSHA256 uint8 = 2
	DigestSHA384 uint8 = 4

	// RSA key size bounds (RFC 5702, D-0059).
	DefaultRSABits = 2048
	MinRSABits     = 2048
	MaxRSABits     = 4096

	// keyFlags are the ones of a key of a zone that its DS record is made of (RFC 4034, section
	// 2.1.1): Zone Key and Secure Entry Point.
	keyFlags = 1<<8 | 1
	// keyProtocol is the only one there is (RFC 4034, section 2.1.2).
	keyProtocol = 3
	// pointLen is the length of an ECDSA P-256 public key (RFC 6605, section 4): the two coordinates.
	pointLen = 64
	// point384Len is the length of an ECDSA P-384 public key (RFC 6605, section 4).
	point384Len = 96
)

// Errors of the keys. They say nothing of what was given.
var (
	ErrPublicKey            = errors.New("dnssec: not the DNSKEY record of a supported key of this server, with flags 257")
	ErrPrivateKey           = errors.New("dnssec: not a valid private key for the algorithm")
	ErrUnsupportedAlgorithm = errors.New("dnssec: unsupported or obsolete DNSSEC algorithm (supported: 8, 10, 13, 14, 15, 16)")
	ErrWeakKeySize          = errors.New("dnssec: RSA key size must be 2048, 3072, or 4096 bits")
)

// SupportedAlgorithm reports whether alg is an active DNSSEC algorithm supported by the server (D-0059).
// Obsolete algorithms under RFC 8624 (1, 5, 7) and unknown codes return false.
func SupportedAlgorithm(alg uint8) bool {
	switch alg {
	case AlgRSASHA256, AlgRSASHA512, AlgECDSAP256SHA256, AlgECDSAP384SHA384, AlgED25519, AlgED448:
		return true
	default:
		return false
	}
}

// IsRSA reports whether alg is an RSA DNSSEC algorithm (8 or 10).
func IsRSA(alg uint8) bool {
	return alg == AlgRSASHA256 || alg == AlgRSASHA512
}

// AlgorithmName returns the IANA mnemonic of alg, or its decimal number if unknown.
func AlgorithmName(alg uint8) string {
	switch alg {
	case AlgRSASHA256:
		return "RSASHA256"
	case AlgRSASHA512:
		return "RSASHA512"
	case AlgECDSAP256SHA256:
		return "ECDSAP256SHA256"
	case AlgECDSAP384SHA384:
		return "ECDSAP384SHA384"
	case AlgED25519:
		return "ED25519"
	case AlgED448:
		return "ED448"
	default:
		return strconv.Itoa(int(alg))
	}
}

// ParseAlgorithm parses an algorithm number or IANA mnemonic (case-insensitive).
func ParseAlgorithm(s string) (uint8, error) {
	s = strings.TrimSpace(s)
	if n, err := strconv.Atoi(s); err == nil {
		if n < 0 || n > 255 || !SupportedAlgorithm(uint8(n)) {
			return 0, ErrUnsupportedAlgorithm
		}
		return uint8(n), nil
	}
	switch strings.ToUpper(s) {
	case "RSASHA256":
		return AlgRSASHA256, nil
	case "RSASHA512":
		return AlgRSASHA512, nil
	case "ECDSAP256SHA256", "ECDSAP256":
		return AlgECDSAP256SHA256, nil
	case "ECDSAP384SHA384", "ECDSAP384":
		return AlgECDSAP384SHA384, nil
	case "ED25519":
		return AlgED25519, nil
	case "ED448":
		return AlgED448, nil
	default:
		return 0, ErrUnsupportedAlgorithm
	}
}

// ValidateKeyParams validates an algorithm and optional RSA key bit size, returning the resolved bit size
// (0 for non-RSA algorithms, or 2048/3072/4096 for RSA).
func ValidateKeyParams(alg uint8, bits int) (int, error) {
	if !SupportedAlgorithm(alg) {
		return 0, ErrUnsupportedAlgorithm
	}
	if IsRSA(alg) {
		if bits == 0 {
			return DefaultRSABits, nil
		}
		if bits != 2048 && bits != 3072 && bits != 4096 {
			return 0, ErrWeakKeySize
		}
		return bits, nil
	}
	if bits != 0 {
		return 0, errors.New("dnssec: key_bits is only applicable to RSA algorithms (8 and 10)")
	}
	return 0, nil
}

// PublicKey is the public part of the key of a zone. Two of them are == when they are the same key.
type PublicKey struct {
	algorithm uint8
	key       string // wire-format public key bytes after the 4-byte DNSKEY header
	tag       uint16
	bits      uint16
}

// ParsePublicKey reads the data of the DNSKEY record that PublicKey.AppendData writes.
func ParsePublicKey(data []byte) (PublicKey, error) {
	data = bytes.Clone(data) // what is checked is what is kept
	if len(data) < 5 {
		return PublicKey{}, ErrPublicKey
	}
	flags := binary.BigEndian.Uint16(data[0:2])
	if flags != keyFlags || data[2] != keyProtocol {
		return PublicKey{}, ErrPublicKey
	}
	alg := data[3]
	if !SupportedAlgorithm(alg) {
		return PublicKey{}, ErrPublicKey
	}
	raw := data[4:]
	var bits int
	switch alg {
	case AlgECDSAP256SHA256:
		if len(raw) != pointLen {
			return PublicKey{}, ErrPublicKey
		}
		if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, raw...)); err != nil {
			return PublicKey{}, ErrPublicKey
		}
		bits = 256
	case AlgECDSAP384SHA384:
		if len(raw) != point384Len {
			return PublicKey{}, ErrPublicKey
		}
		if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), append([]byte{4}, raw...)); err != nil {
			return PublicKey{}, ErrPublicKey
		}
		bits = 384
	case AlgED25519:
		if len(raw) != ed25519.PublicKeySize {
			return PublicKey{}, ErrPublicKey
		}
		bits = 256
	case AlgED448:
		if len(raw) != ed448.PublicKeySize {
			return PublicKey{}, ErrPublicKey
		}
		bits = 456
	case AlgRSASHA256, AlgRSASHA512:
		pub, err := parseRSAPublicKey(raw)
		if err != nil {
			return PublicKey{}, ErrPublicKey
		}
		bits = pub.N.BitLen()
	}
	return PublicKey{algorithm: alg, key: string(raw), tag: keyTag(data), bits: uint16(bits & 0xffff)}, nil
}

// parseRSAPublicKey parses RFC 3110 §2 RSA DNSKEY public key bytes and enforces >= 2048 and <= 4096 bits.
func parseRSAPublicKey(raw []byte) (*rsa.PublicKey, error) {
	if len(raw) < 4 {
		return nil, ErrPublicKey
	}
	var expLen, off int
	if raw[0] != 0 {
		expLen = int(raw[0])
		off = 1
	} else {
		if len(raw) < 4 {
			return nil, ErrPublicKey
		}
		expLen = int(binary.BigEndian.Uint16(raw[1:3]))
		off = 3
		if expLen < 256 {
			return nil, ErrPublicKey
		}
	}
	if expLen == 0 || expLen > 4 || off+expLen >= len(raw) {
		return nil, ErrPublicKey
	}
	expBytes := raw[off : off+expLen]
	modBytes := raw[off+expLen:]
	if expBytes[0] == 0 || modBytes[0] == 0 {
		return nil, ErrPublicKey
	}
	var e int
	for _, b := range expBytes {
		e = (e << 8) | int(b)
	}
	if e < 3 || e%2 == 0 {
		return nil, ErrPublicKey
	}
	n := new(big.Int).SetBytes(modBytes)
	bits := n.BitLen()
	if bits < MinRSABits || bits > MaxRSABits {
		return nil, ErrPublicKey
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

// encodeRSAPublicKey encodes an RSA public key in RFC 3110 §2 DNSKEY format.
func encodeRSAPublicKey(pub *rsa.PublicKey) []byte {
	exp := big.NewInt(int64(pub.E)).Bytes()
	mod := pub.N.Bytes()
	var out []byte
	if len(exp) <= 255 {
		out = make([]byte, 0, 1+len(exp)+len(mod))
		out = append(out, byte(len(exp)&0xff))
	} else {
		out = make([]byte, 0, 3+len(exp)+len(mod))
		out = append(out, 0, byte((len(exp)>>8)&0xff), byte(len(exp)&0xff))
	}
	out = append(out, exp...)
	return append(out, mod...)
}

// AppendData appends to dst the data of the DNSKEY record of the key.
func (k PublicKey) AppendData(dst []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, keyFlags)
	dst = append(dst, keyProtocol, k.algorithm)
	return append(dst, k.key...)
}

// Algorithm returns the DNSSEC algorithm number of the key.
func (k PublicKey) Algorithm() uint8 { return k.algorithm }

// KeyBits returns the key size in bits (e.g. 256 for P-256/Ed25519, 384 for P-384, 456 for Ed448, 2048/3072/4096 for RSA).
func (k PublicKey) KeyBits() int { return int(k.bits) }

// SignatureBytes returns the raw cryptographic signature length produced by this key.
func (k PublicKey) SignatureBytes() int {
	switch k.algorithm {
	case AlgECDSAP256SHA256:
		return pointLen
	case AlgECDSAP384SHA384:
		return point384Len
	case AlgED25519:
		return ed25519.SignatureSize
	case AlgED448:
		return ed448.SignatureSize
	case AlgRSASHA256, AlgRSASHA512:
		if k.bits == 0 {
			return DefaultRSABits / 8
		}
		return (int(k.bits) + 7) / 8
	default:
		return pointLen
	}
}

// Tag returns the key tag, the number that signatures and DS records tell keys apart by (RFC 4034,
// appendix B). Two keys may have the same one.
func (k PublicKey) Tag() uint16 { return k.tag }

// String returns the key tag and the algorithm.
func (k PublicKey) String() string { return "DNSSEC key " + strconv.Itoa(int(k.tag)) }

// DS returns the data of the SHA-256 (digest type 2) DS record that the zone above has to have
// (RFC 4034, section 5; RFC 4509).
func (k PublicKey) DS(zone dns.Name) []byte {
	ds := binary.BigEndian.AppendUint16(nil, k.tag)
	ds = append(ds, k.algorithm, DigestSHA256)
	digest := keyDigest256(zone, k.AppendData(nil))
	return append(ds, digest[:]...)
}

// DS384 returns the data of the SHA-384 (digest type 4) DS record (RFC 6605).
func (k PublicKey) DS384(zone dns.Name) []byte {
	ds := binary.BigEndian.AppendUint16(nil, k.tag)
	ds = append(ds, k.algorithm, DigestSHA384)
	digest := keyDigest384(zone, k.AppendData(nil))
	return append(ds, digest[:]...)
}

// DSRecords returns both DS records (SHA-256 type 2 and SHA-384 type 4) for the key (specs/006, D-0059).
func (k PublicKey) DSRecords(zone dns.Name) [][]byte {
	return [][]byte{k.DS(zone), k.DS384(zone)}
}

// keyDigest256 returns the SHA-256 digest of a DS record, from the data of the DNSKEY one.
func keyDigest256(zone dns.Name, dnskey []byte) [sha256.Size]byte {
	return sha256.Sum256(append(zone.Lower().AppendWire(nil), dnskey...))
}

// keyDigest384 returns the SHA-384 digest of a DS record, from the data of the DNSKEY one.
func keyDigest384(zone dns.Name, dnskey []byte) [sha512.Size384]byte {
	return sha512.Sum384(append(zone.Lower().AppendWire(nil), dnskey...))
}

// keyTag computes the tag of a key from the data of its DNSKEY record, of any algorithm but 1.
func keyTag(dnskey []byte) uint16 {
	sum := uint32(0)
	for i, b := range dnskey {
		if i%2 == 0 {
			sum += uint32(b) << 8
		} else {
			sum += uint32(b)
		}
	}
	sum += sum >> 16
	return uint16(sum & 0xffff)
}

// PrivateKey is the key of a zone. It is immutable until Clear is called, and only Secret shows what it has to hide.
type PrivateKey struct {
	public PublicKey
	// The key itself is nowhere else. These are functions because fmt prints what is in a field
	// that is not exported, without calling its methods, but of a function only the address.
	sign    func(data []byte) ([]byte, error)
	secret  func() []byte
	clearFn func()
}

// Clear zeroes all in-memory secret material held by k (F17, D-0064).
// It is idempotent and safe to call on a nil or zero-value PrivateKey.
func (k *PrivateKey) Clear() {
	if k != nil && k.clearFn != nil {
		k.clearFn()
	}
}

func clearBigInt(x *big.Int) {
	if x != nil {
		clear(x.Bits())
		x.SetInt64(0)
	}
}

func clearRSAKey(key *rsa.PrivateKey) {
	if key == nil {
		return
	}
	clearBigInt(key.D)
	for _, p := range key.Primes {
		clearBigInt(p)
	}
	clearBigInt(key.Precomputed.Dp)
	clearBigInt(key.Precomputed.Dq)
	clearBigInt(key.Precomputed.Qinv)
}

// GenerateKey returns a new ECDSA P-256 key, whose tag is not the one of any of the others given.
// While the key of a zone is being changed, the zone has both, and Start asks for different tags.
func GenerateKey(others ...PublicKey) (*PrivateKey, error) {
	return GenerateKeyWithAlgorithm(AlgECDSAP256SHA256, 0, others...)
}

// GenerateKeyWithAlgorithm returns a new key for alg (and RSA bits when alg is 8 or 10), whose tag
// does not collide with any of others.
func GenerateKeyWithAlgorithm(alg uint8, bits int, others ...PublicKey) (*PrivateKey, error) {
	resolvedBits, err := ValidateKeyParams(alg, bits)
	if err != nil {
		return nil, err
	}
	return generateKeyWith(others, func() (*PrivateKey, error) {
		switch alg {
		case AlgECDSAP256SHA256:
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, err
			}
			return newECDSAKey(AlgECDSAP256SHA256, key)
		case AlgECDSAP384SHA384:
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				return nil, err
			}
			return newECDSAKey(AlgECDSAP384SHA384, key)
		case AlgED25519:
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			defer clear(priv)
			seed := priv.Seed()
			defer clear(seed)
			return newEd25519Key(seed)
		case AlgED448:
			_, priv, err := ed448.GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			defer clear(priv)
			seed := priv.Seed()
			defer clear(seed)
			return newEd448Key(seed)
		case AlgRSASHA256, AlgRSASHA512:
			key, err := rsa.GenerateKey(rand.Reader, resolvedBits)
			if err != nil {
				return nil, err
			}
			return newRSAKey(alg, key)
		default:
			return nil, ErrUnsupportedAlgorithm
		}
	})
}

func generateKey(others []PublicKey, generate func() (*ecdsa.PrivateKey, error)) (*PrivateKey, error) {
	return generateKeyWith(others, func() (*PrivateKey, error) {
		key, err := generate()
		if err != nil {
			return nil, err
		}
		return newECDSAKey(AlgECDSAP256SHA256, key)
	})
}

func generateKeyWith(others []PublicKey, generate func() (*PrivateKey, error)) (*PrivateKey, error) {
	for {
		k, err := generate()
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(others, func(o PublicKey) bool { return o.tag == k.public.tag }) {
			return k, nil
		}
		k.Clear()
	}
}

// ParsePrivateKey reads what Secret returns for ECDSA P-256 (32 bytes, RFC 6605, section 6). It copies the secret.
func ParsePrivateKey(secret []byte) (*PrivateKey, error) {
	return ParsePrivateKeyWithAlgorithm(AlgECDSAP256SHA256, secret)
}

// ParsePrivateKeyWithAlgorithm reads the stored secret bytes for alg. It copies the secret
// and zeroes its temporary working buffer before returning (F17, D-0064).
func ParsePrivateKeyWithAlgorithm(alg uint8, secret []byte) (*PrivateKey, error) {
	copied := bytes.Clone(secret)
	defer clear(copied)
	switch alg {
	case AlgECDSAP256SHA256:
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), copied)
		if err != nil {
			return nil, ErrPrivateKey
		}
		return newECDSAKey(AlgECDSAP256SHA256, key)
	case AlgECDSAP384SHA384:
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), copied)
		if err != nil {
			return nil, ErrPrivateKey
		}
		return newECDSAKey(AlgECDSAP384SHA384, key)
	case AlgED25519:
		if len(copied) != ed25519.SeedSize {
			return nil, ErrPrivateKey
		}
		return newEd25519Key(copied)
	case AlgED448:
		if len(copied) != ed448.SeedSize {
			return nil, ErrPrivateKey
		}
		return newEd448Key(copied)
	case AlgRSASHA256, AlgRSASHA512:
		key, err := x509.ParsePKCS1PrivateKey(copied)
		if err != nil {
			return nil, ErrPrivateKey
		}
		if key.N.BitLen() < MinRSABits || key.N.BitLen() > MaxRSABits || key.Validate() != nil {
			clearRSAKey(key)
			return nil, ErrPrivateKey
		}
		k, err := newRSAKey(alg, key)
		if err != nil {
			clearRSAKey(key)
			return nil, err
		}
		return k, nil
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func newECDSAKey(alg uint8, key *ecdsa.PrivateKey) (*PrivateKey, error) {
	secret, err := key.Bytes()
	if err != nil {
		return nil, ErrPrivateKey
	}
	point, err := key.PublicKey.Bytes()
	wantLen, halfLen, bits := pointLen, pointLen/2, uint16(256)
	if alg == AlgECDSAP384SHA384 {
		wantLen, halfLen, bits = point384Len, point384Len/2, 384
	}
	if err != nil || len(point) != 1+wantLen {
		clear(secret)
		return nil, ErrPrivateKey
	}
	k := &PrivateKey{
		sign: func(data []byte) ([]byte, error) {
			if key == nil {
				return nil, ErrPrivateKey
			}
			var digest []byte
			if alg == AlgECDSAP384SHA384 {
				h := sha512.Sum384(data)
				digest = h[:]
			} else {
				h := sha256.Sum256(data)
				digest = h[:]
			}
			r, s, err := ecdsa.Sign(rand.Reader, key, digest)
			if err != nil {
				return nil, err
			}
			sig := make([]byte, wantLen)
			r.FillBytes(sig[:halfLen])
			s.FillBytes(sig[halfLen:])
			return sig, nil
		},
		secret: func() []byte { return bytes.Clone(secret) },
		clearFn: func() {
			clear(secret)
			// (ecdsa.PrivateKey).D is deprecated in Go 1.26+ (SA1019); drop the reference directly.
			key = nil
		},
	}
	k.public = PublicKey{algorithm: alg, key: string(point[1:]), bits: bits}
	k.public.tag = keyTag(k.public.AppendData(nil))
	return k, nil
}

func newEd25519Key(seed []byte) (*PrivateKey, error) {
	s := bytes.Clone(seed)
	priv := ed25519.NewKeyFromSeed(s)
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		clear(s)
		clear(priv)
		return nil, ErrPrivateKey
	}
	k := &PrivateKey{
		sign: func(data []byte) ([]byte, error) {
			if priv == nil {
				return nil, ErrPrivateKey
			}
			return ed25519.Sign(priv, data), nil
		},
		secret: func() []byte { return bytes.Clone(s) },
		clearFn: func() {
			clear(s)
			clear(priv)
			priv = nil
		},
	}
	k.public = PublicKey{algorithm: AlgED25519, key: string(pub), bits: 256}
	k.public.tag = keyTag(k.public.AppendData(nil))
	return k, nil
}

func newEd448Key(seed []byte) (*PrivateKey, error) {
	s := bytes.Clone(seed)
	priv := ed448.NewKeyFromSeed(s)
	pub, ok := priv.Public().(ed448.PublicKey)
	if !ok || len(pub) != ed448.PublicKeySize {
		clear(s)
		clear(priv)
		return nil, ErrPrivateKey
	}
	k := &PrivateKey{
		sign: func(data []byte) ([]byte, error) {
			if priv == nil {
				return nil, ErrPrivateKey
			}
			return ed448.Sign(priv, data, ""), nil
		},
		secret: func() []byte { return bytes.Clone(s) },
		clearFn: func() {
			clear(s)
			clear(priv)
			priv = nil
		},
	}
	k.public = PublicKey{algorithm: AlgED448, key: string(pub), bits: 456}
	k.public.tag = keyTag(k.public.AppendData(nil))
	return k, nil
}

func newRSAKey(alg uint8, key *rsa.PrivateKey) (*PrivateKey, error) {
	if key == nil || key.N == nil || key.N.BitLen() < MinRSABits || key.N.BitLen() > MaxRSABits {
		clearRSAKey(key)
		return nil, ErrPrivateKey
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	rawPub := encodeRSAPublicKey(&key.PublicKey)
	k := &PrivateKey{
		sign: func(data []byte) ([]byte, error) {
			if key == nil {
				return nil, ErrPrivateKey
			}
			if alg == AlgRSASHA512 {
				h := sha512.Sum512(data)
				return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA512, h[:])
			}
			h := sha256.Sum256(data)
			return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
		},
		secret: func() []byte { return bytes.Clone(der) },
		clearFn: func() {
			clear(der)
			clearRSAKey(key)
			key = nil
		},
	}
	k.public = PublicKey{algorithm: alg, key: string(rawPub), bits: uint16(key.N.BitLen() & 0xffff)}
	k.public.tag = keyTag(k.public.AppendData(nil))
	return k, nil
}

// Public returns the public part.
func (k PrivateKey) Public() PublicKey { return k.public }

// Secret returns the private value, which is only for the encrypted storage of the server.
func (k PrivateKey) Secret() []byte { return k.secret() }

// String returns the same as the one of the public part.
func (k PrivateKey) String() string { return k.public.String() }

// GoString is String, for the verb %#v.
func (k PrivateKey) GoString() string { return k.String() }
