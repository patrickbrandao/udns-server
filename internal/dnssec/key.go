package dnssec

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"strconv"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	// Algorithm is the number of ECDSA P-256 with SHA-256 (RFC 6605, section 4), the only
	// algorithm that the server signs with (D-0015).
	Algorithm = 13
	// SecretLen is the length of what PrivateKey.Secret returns.
	SecretLen = 32

	// keyFlags are the ones of a key of a zone that its DS record is made of (RFC 4034, section
	// 2.1.1): Zone Key and Secure Entry Point.
	keyFlags = 1<<8 | 1
	// keyProtocol is the only one there is (RFC 4034, section 2.1.2).
	keyProtocol = 3
	// digestSHA256 is the number of SHA-256 in a DS record (RFC 4509, section 2.1).
	digestSHA256 = 2
	// pointLen is the length of a public key (RFC 6605, section 4): the two coordinates.
	pointLen = 64
)

// Errors of the keys. They say nothing of what was given.
var (
	ErrPublicKey  = errors.New("dnssec: not the DNSKEY record of a key of this server: ECDSA P-256 with SHA-256, with flags 257")
	ErrPrivateKey = errors.New("dnssec: not a private key of ECDSA P-256")
)

// PublicKey is the public part of the key of a zone. Two of them are == when they are the same key.
type PublicKey struct {
	point [pointLen]byte
	tag   uint16
}

// ParsePublicKey reads the data of the DNSKEY record that PublicKey.AppendData writes.
func ParsePublicKey(data []byte) (PublicKey, error) {
	data = bytes.Clone(data) // what is checked is what is kept
	head := binary.BigEndian.AppendUint16(nil, keyFlags)
	point, ok := bytes.CutPrefix(data, append(head, keyProtocol, Algorithm))
	if !ok || len(point) != pointLen {
		return PublicKey{}, ErrPublicKey
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, point...)); err != nil {
		return PublicKey{}, ErrPublicKey
	}
	return PublicKey{point: [pointLen]byte(point), tag: keyTag(data)}, nil
}

// AppendData appends to dst the data of the DNSKEY record of the key.
func (k PublicKey) AppendData(dst []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, keyFlags)
	dst = append(dst, keyProtocol, Algorithm)
	return append(dst, k.point[:]...)
}

// Tag returns the key tag, the number that signatures and DS records tell keys apart by (RFC 4034,
// appendix B). Two keys may have the same one.
func (k PublicKey) Tag() uint16 { return k.tag }

// String returns the key tag and the algorithm.
func (k PublicKey) String() string { return "DNSSEC key " + strconv.Itoa(int(k.tag)) }

// DS returns the data of the DS record that the zone above has to have (RFC 4034, section 5; RFC
// 4509).
func (k PublicKey) DS(zone dns.Name) []byte {
	ds := binary.BigEndian.AppendUint16(nil, k.tag)
	ds = append(ds, Algorithm, digestSHA256)
	digest := keyDigest(zone, k.AppendData(nil))
	return append(ds, digest[:]...)
}

// keyDigest returns the digest of a DS record with SHA-256, from the data of the DNSKEY one.
func keyDigest(zone dns.Name, dnskey []byte) [sha256.Size]byte {
	return sha256.Sum256(append(zone.Lower().AppendWire(nil), dnskey...))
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

// PrivateKey is the key of a zone. It is immutable, and only Secret shows what it has to hide.
type PrivateKey struct {
	public PublicKey
	// The key itself is nowhere else. These are functions because fmt prints what is in a field
	// that is not exported, without calling its methods, but of a function only the address.
	sign   func(digest [sha256.Size]byte) (signature [pointLen]byte, err error)
	secret func() []byte
}

// GenerateKey returns a new key, whose tag is not the one of any of the others given. While the key
// of a zone is being changed, the zone has both, and Start asks for different tags.
func GenerateKey(others ...PublicKey) (*PrivateKey, error) {
	return generateKey(others, func() (*ecdsa.PrivateKey, error) {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	})
}

func generateKey(others []PublicKey, generate func() (*ecdsa.PrivateKey, error)) (*PrivateKey, error) {
	for {
		key, err := generate()
		if err != nil {
			return nil, err
		}
		k, err := newPrivateKey(key)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(others, func(o PublicKey) bool { return o.tag == k.public.tag }) {
			return k, nil
		}
	}
}

// ParsePrivateKey reads what Secret returns: the private value, in 32 bytes, as RFC 6605, section 6,
// shows it. It copies the secret.
func ParsePrivateKey(secret []byte) (*PrivateKey, error) {
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Clone(secret))
	if err != nil {
		return nil, ErrPrivateKey
	}
	return newPrivateKey(key)
}

func newPrivateKey(key *ecdsa.PrivateKey) (*PrivateKey, error) {
	secret, err := key.Bytes()
	if err != nil {
		return nil, ErrPrivateKey
	}
	point, err := key.PublicKey.Bytes()
	if err != nil || len(point) != 1+pointLen {
		return nil, ErrPrivateKey
	}
	k := &PrivateKey{
		sign: func(digest [sha256.Size]byte) (signature [pointLen]byte, err error) {
			r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
			if err == nil { // each one in half of the signature (RFC 6605, section 4)
				r.FillBytes(signature[:pointLen/2])
				s.FillBytes(signature[pointLen/2:])
			}
			return signature, err
		},
		secret: func() []byte { return bytes.Clone(secret) },
	}
	k.public.point = [pointLen]byte(point[1:])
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
