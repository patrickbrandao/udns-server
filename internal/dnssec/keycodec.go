package dnssec

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is used solely for PBKDF2-HMAC-SHA1 decryption interoperability with OpenSSL PBES2 keys (RFC 8018)
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	stdhash "hash"
	"math"
	"math/big"
	"math/bits"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// ExportFormat selects the serialization format of ExportPrivateKey (specs/020 §2, D-0071).
type ExportFormat string

const (
	// ExportPKCS8EncryptedPEM exports a PBES2 AES-256-GCM encrypted PKCS#8 PEM block
	// ("ENCRYPTED PRIVATE KEY") protected by a passphrase of at least MinExportPassphraseLen bytes.
	ExportPKCS8EncryptedPEM ExportFormat = "pkcs8_encrypted_pem"
	// ExportPKCS8PEM exports an unencrypted PKCS#8 PEM block ("PRIVATE KEY").
	ExportPKCS8PEM ExportFormat = "pkcs8_pem"
	// ExportBINDPrivate exports a BIND 9 v1.3 key pair (.key and .private) with its canonical filename base.
	ExportBINDPrivate ExportFormat = "bind_private"

	// MinExportPassphraseLen is the minimum passphrase length in bytes required when encrypting
	// private keys for export (specs/020 §2, D-0071).
	MinExportPassphraseLen = 12

	// maxKeyImportBytes bounds the size of any PEM or BIND private/public key payload accepted
	// for decoding or import to prevent memory and CPU abuse.
	maxKeyImportBytes = 1 << 20 // 1 MiB

	pbes2DefaultIterations = 210_000
	pbes2MinIterations     = 1
	pbes2MaxIterations     = 10_000_000
	pbes2SaltLen           = 16
	pbes2MaxSaltLen        = 1024
	aesGCMNonceLen         = 12
	aesGCMDefaultICVLen    = 12 // RFC 5084 §3.2 DEFAULT 12
	aesGCMStandardICVLen   = 16
	aesGCMMaxICVLen        = 16

	pemTypePrivateKey          = "PRIVATE KEY"
	pemTypeEncryptedPrivateKey = "ENCRYPTED PRIVATE KEY"
	pemTypeECPrivateKey        = "EC PRIVATE KEY"
	pemTypeRSAPrivateKey       = "RSA PRIVATE KEY"
)

// Codec errors. None of them ever include private key material or passphrases.
var (
	ErrPassphraseTooShort    = errors.New("dnssec: export passphrase must be at least 12 bytes")
	ErrPassphraseRequired    = errors.New("dnssec: passphrase is required for encrypted private key")
	ErrDecryptFailed         = errors.New("dnssec: failed to decrypt encrypted private key")
	ErrInvalidKeyFormat      = errors.New("dnssec: unsupported or malformed private key format")
	ErrAlgorithmRequired     = errors.New("dnssec: explicit DNSSEC algorithm (8 or 10) is required for RSA PEM keys")
	ErrAlgorithmMismatch     = errors.New("dnssec: private key type does not match requested DNSSEC algorithm")
	ErrPublicKeyMismatch     = errors.New("dnssec: public key does not match private key")
	ErrPublicKeyZoneMismatch = errors.New("dnssec: public key owner name does not match target zone")
	ErrUnsupportedFormat     = errors.New("dnssec: unsupported export format")
)

// ASN.1 OIDs for PKCS#8 / PBES2 (RFC 5958, RFC 8018, RFC 5084, RFC 3565, RFC 8410).
var (
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACWithSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidAES128CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES256CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidAES256GCM      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 46}
	oidRSAEncryption  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECPublicKey    = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidEd25519        = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448          = asn1.ObjectIdentifier{1, 3, 101, 113}
)

// ImportKeyOptions configures ImportPrivateKey.
type ImportKeyOptions struct {
	// Algorithm is the DNSSEC algorithm number (8, 10, 13, 14, 15, 16).
	// For unambiguous PEM keys (ECDSA P-256/P-384, Ed25519, Ed448) and BIND v1.3 keys,
	// Algorithm may be 0 and is inferred automatically. For RSA PEM keys, Algorithm must
	// be explicitly specified as 8 (RSASHA256) or 10 (RSASHA512).
	Algorithm uint8
	// Passphrase decrypts PKCS#8 "ENCRYPTED PRIVATE KEY" PEM inputs.
	Passphrase []byte
	// PublicKey optionally supplies the expected public key (BIND .key text,
	// DNSKEY RDATA text, or wire DNSKEY RDATA) to cross-check against the private key.
	PublicKey []byte
	// Zone optionally specifies the expected zone name when cross-checking a BIND .key
	// PublicKey record. When non-root and PublicKey contains an explicit owner name
	// (not "@" and not bare RDATA), the owner name must match Zone case-insensitively.
	Zone dns.Name
}

// ExportedKey holds serialized private key material returned by ExportPrivateKey.
// Callers must invoke Clear() after writing or transmitting the exported material (D-0064).
type ExportedKey struct {
	Format       ExportFormat
	Algorithm    uint8
	KeyTag       uint16
	KeyBits      int
	FilenameBase string
	PrivatePEM   []byte
	PublicPEM    []byte
}

// Clear zeroes all secret buffers held by e (D-0064). It is idempotent and safe on a nil receiver.
func (e *ExportedKey) Clear() {
	if e == nil {
		return
	}
	clear(e.PrivatePEM)
	e.PrivatePEM = nil
	clear(e.PublicPEM)
	e.PublicPEM = nil
}

// String returns non-sensitive metadata about e so fmt never prints private material.
func (e ExportedKey) String() string {
	return fmt.Sprintf("ExportedKey{format=%s alg=%d tag=%d}", e.Format, e.Algorithm, e.KeyTag)
}

// GoString returns String so %#v never prints private material.
func (e ExportedKey) GoString() string { return e.String() }

// ASN.1 structures for RFC 5958 / RFC 8018 / RFC 5084 / RFC 8410.
type encryptedPrivateKeyInfo struct {
	Algo          pkix.AlgorithmIdentifier
	EncryptedData []byte
}

type pbes2Params struct {
	KDF       pkix.AlgorithmIdentifier
	EncScheme pkix.AlgorithmIdentifier
}

type pbkdf2ParamsMarshal struct {
	Salt           []byte
	IterationCount int
	PRF            pkix.AlgorithmIdentifier
}

type gcmParameters struct {
	Nonce  []byte
	ICVLen int `asn1:"optional,default:12"`
}

type pkcs8PrivateKeyMarshal struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// EncryptPKCS8PEM encrypts a PKCS#8 PrivateKeyInfo DER blob into a PEM block of type
// "ENCRYPTED PRIVATE KEY" using PBES2 (PBKDF2-HMAC-SHA256, 210,000 iterations, 16-byte random salt)
// and AES-256-GCM (OID 2.16.840.1.101.3.4.1.46, 12-byte random nonce, 16-byte tag).
// Passphrase must be at least MinExportPassphraseLen bytes. All temporary key buffers are zeroed (D-0064).
func EncryptPKCS8PEM(pkcs8DER []byte, passphrase []byte) ([]byte, error) {
	return encryptPKCS8PEMWithIter(pkcs8DER, passphrase, pbes2DefaultIterations)
}

func encryptPKCS8PEMWithIter(pkcs8DER []byte, passphrase []byte, iterations int) ([]byte, error) {
	if len(passphrase) < MinExportPassphraseLen {
		return nil, ErrPassphraseTooShort
	}
	if len(pkcs8DER) == 0 || len(pkcs8DER) > maxKeyImportBytes {
		return nil, ErrInvalidKeyFormat
	}
	if iterations < pbes2MinIterations || iterations > pbes2MaxIterations {
		return nil, ErrInvalidKeyFormat
	}

	salt := make([]byte, pbes2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, aesGCMNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	dk, err := pbkdf2.Key(sha256.New, string(passphrase), salt, iterations, 32)
	if err != nil {
		return nil, ErrInvalidKeyFormat
	}
	defer clear(dk)

	block, err := aes.NewCipher(dk)
	if err != nil {
		return nil, ErrInvalidKeyFormat
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalidKeyFormat
	}
	ciphertext := gcm.Seal(nil, nonce, pkcs8DER, nil)

	kdfParamBytes, err := asn1.Marshal(pbkdf2ParamsMarshal{
		Salt:           salt,
		IterationCount: iterations,
		PRF: pkix.AlgorithmIdentifier{
			Algorithm:  oidHMACWithSHA256,
			Parameters: asn1.NullRawValue,
		},
	})
	if err != nil {
		return nil, err
	}

	gcmParamBytes, err := asn1.Marshal(gcmParameters{
		Nonce:  nonce,
		ICVLen: aesGCMStandardICVLen,
	})
	if err != nil {
		return nil, err
	}

	pbes2ParamBytes, err := asn1.Marshal(pbes2Params{
		KDF: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBKDF2,
			Parameters: asn1.RawValue{FullBytes: kdfParamBytes},
		},
		EncScheme: pkix.AlgorithmIdentifier{
			Algorithm:  oidAES256GCM,
			Parameters: asn1.RawValue{FullBytes: gcmParamBytes},
		},
	})
	if err != nil {
		return nil, err
	}

	encInfoDER, err := asn1.Marshal(encryptedPrivateKeyInfo{
		Algo: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBES2,
			Parameters: asn1.RawValue{FullBytes: pbes2ParamBytes},
		},
		EncryptedData: ciphertext,
	})
	if err != nil {
		return nil, err
	}

	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeEncryptedPrivateKey,
		Bytes: encInfoDER,
	}), nil
}

// DecryptPKCS8PEM decrypts a PBES2 PKCS#8 "ENCRYPTED PRIVATE KEY" PEM block and returns
// the plaintext PKCS#8 PrivateKeyInfo DER bytes. It supports PBKDF2 with HMAC-SHA256,
// HMAC-SHA512, and HMAC-SHA1 (for OpenSSL interoperability), and encryption schemes
// AES-256-GCM, AES-256-CBC, and AES-128-CBC. Callers must clear the returned slice (D-0064).
func DecryptPKCS8PEM(pemBytes []byte, passphrase []byte) ([]byte, error) {
	return decryptPKCS8PEMWithLimit(pemBytes, passphrase, pbes2MaxIterations)
}

func decryptPKCS8PEMWithLimit(pemBytes []byte, passphrase []byte, maxIter int) ([]byte, error) {
	block, err := decodeSinglePEMBlock(pemBytes)
	if err != nil {
		return nil, err
	}
	defer clear(block.Bytes)
	if block.Type != pemTypeEncryptedPrivateKey {
		return nil, ErrInvalidKeyFormat
	}
	return decryptPKCS8DER(block.Bytes, passphrase, maxIter)
}

func decryptPKCS8DER(der []byte, passphrase []byte, maxIter int) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, ErrPassphraseRequired
	}
	var encInfo encryptedPrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &encInfo)
	if err != nil || len(rest) != 0 {
		return nil, ErrInvalidKeyFormat
	}
	if !encInfo.Algo.Algorithm.Equal(oidPBES2) || len(encInfo.Algo.Parameters.FullBytes) == 0 {
		return nil, ErrInvalidKeyFormat
	}

	var params pbes2Params
	rest, err = asn1.Unmarshal(encInfo.Algo.Parameters.FullBytes, &params)
	if err != nil || len(rest) != 0 {
		return nil, ErrInvalidKeyFormat
	}
	if !params.KDF.Algorithm.Equal(oidPBKDF2) || len(params.KDF.Parameters.FullBytes) == 0 {
		return nil, ErrInvalidKeyFormat
	}

	var keyLen int
	switch {
	case params.EncScheme.Algorithm.Equal(oidAES256GCM), params.EncScheme.Algorithm.Equal(oidAES256CBC):
		keyLen = 32
	case params.EncScheme.Algorithm.Equal(oidAES128CBC):
		keyLen = 16
	default:
		return nil, ErrInvalidKeyFormat
	}

	salt, iter, prfHash, err := parsePBKDF2Params(params.KDF.Parameters.FullBytes, keyLen, maxIter)
	if err != nil {
		return nil, err
	}

	dk, err := pbkdf2.Key(prfHash, string(passphrase), salt, iter, keyLen)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	defer clear(dk)

	block, err := aes.NewCipher(dk)
	if err != nil {
		return nil, ErrDecryptFailed
	}

	switch {
	case params.EncScheme.Algorithm.Equal(oidAES256GCM):
		return decryptAESGCM(block, params.EncScheme.Parameters.FullBytes, encInfo.EncryptedData)
	case params.EncScheme.Algorithm.Equal(oidAES256CBC), params.EncScheme.Algorithm.Equal(oidAES128CBC):
		return decryptAESCBC(block, params.EncScheme.Parameters.FullBytes, encInfo.EncryptedData)
	default:
		return nil, ErrInvalidKeyFormat
	}
}

func parsePBKDF2Params(raw []byte, expectedKeyLen, maxIter int) (salt []byte, iter int, prf func() stdhash.Hash, err error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, 0, nil, ErrInvalidKeyFormat
	}
	body := seq.Bytes

	// 1. salt CHOICE { specified OCTET STRING, ... } — only specified OCTET STRING is supported.
	var saltVal asn1.RawValue
	body, err = asn1.Unmarshal(body, &saltVal)
	if err != nil || saltVal.Class != asn1.ClassUniversal || saltVal.Tag != asn1.TagOctetString || saltVal.IsCompound {
		return nil, 0, nil, ErrInvalidKeyFormat
	}
	if len(saltVal.Bytes) == 0 || len(saltVal.Bytes) > pbes2MaxSaltLen {
		return nil, 0, nil, ErrInvalidKeyFormat
	}
	salt = saltVal.Bytes

	// 2. iterationCount INTEGER (1..MAX).
	body, err = asn1.Unmarshal(body, &iter)
	if err != nil || iter < pbes2MinIterations || iter > maxIter {
		return nil, 0, nil, ErrInvalidKeyFormat
	}

	// 3. keyLength INTEGER (1..MAX) OPTIONAL.
	if len(body) > 0 && body[0] == asn1.TagInteger {
		var keyLen int
		body, err = asn1.Unmarshal(body, &keyLen)
		if err != nil || keyLen <= 0 || keyLen != expectedKeyLen {
			return nil, 0, nil, ErrInvalidKeyFormat
		}
	}

	// 4. prf AlgorithmIdentifier DEFAULT algid-hmacWithSHA1.
	prfOID := oidHMACWithSHA1
	if len(body) > 0 {
		var prfAlg pkix.AlgorithmIdentifier
		body, err = asn1.Unmarshal(body, &prfAlg)
		if err != nil || len(body) != 0 {
			return nil, 0, nil, ErrInvalidKeyFormat
		}
		if len(prfAlg.Parameters.FullBytes) != 0 && !bytes.Equal(prfAlg.Parameters.FullBytes, asn1.NullBytes) {
			return nil, 0, nil, ErrInvalidKeyFormat
		}
		prfOID = prfAlg.Algorithm
	}

	switch {
	case prfOID.Equal(oidHMACWithSHA256):
		prf = sha256.New
	case prfOID.Equal(oidHMACWithSHA512):
		prf = sha512.New
	case prfOID.Equal(oidHMACWithSHA1):
		prf = sha1.New
	default:
		return nil, 0, nil, ErrInvalidKeyFormat
	}

	return salt, iter, prf, nil
}

func decryptAESGCM(block cipher.Block, paramBytes, ciphertext []byte) ([]byte, error) {
	if len(paramBytes) == 0 {
		return nil, ErrInvalidKeyFormat
	}
	var gp gcmParameters
	rest, err := asn1.Unmarshal(paramBytes, &gp)
	if err != nil || len(rest) != 0 {
		return nil, ErrInvalidKeyFormat
	}
	if len(gp.Nonce) != aesGCMNonceLen || gp.ICVLen < aesGCMDefaultICVLen || gp.ICVLen > aesGCMMaxICVLen {
		return nil, ErrInvalidKeyFormat
	}
	if len(ciphertext) < gp.ICVLen {
		return nil, ErrDecryptFailed
	}

	var aead cipher.AEAD
	if gp.ICVLen == aesGCMStandardICVLen {
		aead, err = cipher.NewGCM(block)
	} else {
		aead, err = cipher.NewGCMWithTagSize(block, gp.ICVLen)
	}
	if err != nil {
		return nil, ErrDecryptFailed
	}
	plain, err := aead.Open(nil, gp.Nonce, ciphertext, nil)
	if err != nil {
		clear(plain)
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

func decryptAESCBC(block cipher.Block, paramBytes, ciphertext []byte) ([]byte, error) {
	if len(paramBytes) == 0 {
		return nil, ErrInvalidKeyFormat
	}
	var iv []byte
	rest, err := asn1.Unmarshal(paramBytes, &iv)
	if err != nil || len(rest) != 0 || len(iv) != aes.BlockSize {
		return nil, ErrInvalidKeyFormat
	}
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, ErrDecryptFailed
	}

	plain := make([]byte, len(ciphertext))
	defer clear(plain)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)

	unpadded, ok := unpadPKCS7ConstantTime(plain, aes.BlockSize)
	if !ok || !isSingleASN1Sequence(unpadded) {
		return nil, ErrDecryptFailed
	}
	return bytes.Clone(unpadded), nil
}

// unpadPKCS7ConstantTime validates and strips PKCS#7 padding without branching on padLen
// or leaking padding validity details.
func unpadPKCS7ConstantTime(data []byte, blockSize int) ([]byte, bool) {
	if blockSize <= 0 || blockSize > 255 || len(data) == 0 || len(data)%blockSize != 0 {
		return nil, false
	}
	padLen := int(data[len(data)-1])
	valid := subtle.ConstantTimeLessOrEq(1, padLen) & subtle.ConstantTimeLessOrEq(padLen, blockSize)
	lastBlock := data[len(data)-blockSize:]
	for i, b := range lastBlock {
		inPad := subtle.ConstantTimeLessOrEq(blockSize-i, padLen)
		eq := subtle.ConstantTimeByteEq(b, byte(padLen&0xff))
		valid &= subtle.ConstantTimeSelect(inPad, eq, 1)
	}
	if valid != 1 {
		return nil, false
	}
	return data[:len(data)-padLen], true
}

func isSingleASN1Sequence(der []byte) bool {
	if len(der) == 0 {
		return false
	}
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	return err == nil && len(rest) == 0 && seq.Class == asn1.ClassUniversal && seq.Tag == asn1.TagSequence && seq.IsCompound
}

// MarshalAnyPrivateKeyPKCS8 encodes a supported crypto.PrivateKey (ECDSA P-256/P-384,
// RSA 2048/3072/4096, Ed25519, or Ed448 per RFC 8410 OID 1.3.101.113) as unencrypted PKCS#8 DER.
// Callers must clear the returned slice after use (D-0064).
func MarshalAnyPrivateKeyPKCS8(key crypto.PrivateKey) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if err := validateECDSAPrivateKey(k); err != nil {
			return nil, err
		}
		return x509.MarshalPKCS8PrivateKey(k)
	case *rsa.PrivateKey:
		if err := validateRSAPrivateKey(k); err != nil {
			return nil, err
		}
		return x509.MarshalPKCS8PrivateKey(k)
	case ed25519.PrivateKey:
		if err := validateEd25519PrivateKey(k); err != nil {
			return nil, err
		}
		return x509.MarshalPKCS8PrivateKey(k)
	case *ed25519.PrivateKey:
		if k == nil {
			return nil, ErrPrivateKey
		}
		if err := validateEd25519PrivateKey(*k); err != nil {
			return nil, err
		}
		return x509.MarshalPKCS8PrivateKey(*k)
	case ed448.PrivateKey:
		return marshalEd448PKCS8(k)
	case *ed448.PrivateKey:
		if k == nil {
			return nil, ErrPrivateKey
		}
		return marshalEd448PKCS8(*k)
	default:
		return nil, ErrPrivateKey
	}
}

func marshalEd448PKCS8(k ed448.PrivateKey) ([]byte, error) {
	if err := validateEd448PrivateKey(k); err != nil {
		return nil, err
	}
	seed := bytes.Clone(k.Seed())
	defer clear(seed)
	inner, err := asn1.Marshal(seed)
	if err != nil {
		return nil, ErrPrivateKey
	}
	defer clear(inner)
	// RFC 8410 §3 & §7: Ed448 AlgorithmIdentifier parameters MUST be absent, and privateKey
	// contains the DER-encoded CurvePrivateKey OCTET STRING wrapping the 57-byte seed.
	return asn1.Marshal(pkcs8PrivateKeyMarshal{
		Version: 0,
		Algo: pkix.AlgorithmIdentifier{
			Algorithm: oidEd448,
		},
		PrivateKey: inner,
	})
}

// ParseAnyPrivateKeyPEM parses a PEM-encoded private key in PKCS#8 ("PRIVATE KEY"),
// PBES2 encrypted PKCS#8 ("ENCRYPTED PRIVATE KEY"), SEC1 ("EC PRIVATE KEY"), or
// PKCS#1 ("RSA PRIVATE KEY") format. It supports ECDSA P-256/P-384, RSA 2048/3072/4096,
// Ed25519, and Ed448 (RFC 8410 OID 1.3.101.113), and zeroes temporary buffers (D-0064).
func ParseAnyPrivateKeyPEM(pemBytes, passphrase []byte) (crypto.PrivateKey, error) {
	return parseAnyPrivateKeyPEMWithLimit(pemBytes, passphrase, pbes2MaxIterations)
}

func parseAnyPrivateKeyPEMWithLimit(pemBytes, passphrase []byte, maxIter int) (crypto.PrivateKey, error) {
	block, err := decodeSinglePEMBlock(pemBytes)
	if err != nil {
		return nil, err
	}
	defer clear(block.Bytes)

	switch block.Type {
	case pemTypeEncryptedPrivateKey:
		der, err := decryptPKCS8DER(block.Bytes, passphrase, maxIter)
		if err != nil {
			return nil, err
		}
		defer clear(der)
		return parseAnyPKCS8DER(der)

	case pemTypePrivateKey:
		return parseAnyPKCS8DER(block.Bytes)

	case pemTypeECPrivateKey:
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, ErrPrivateKey
		}
		if err := validateECDSAPrivateKey(k); err != nil {
			return nil, err
		}
		return k, nil

	case pemTypeRSAPrivateKey:
		if err := prevalidateRSAPKCS1DER(block.Bytes); err != nil {
			return nil, err
		}
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, ErrPrivateKey
		}
		if err := validateRSAPrivateKey(k); err != nil {
			clearRSAKey(k)
			return nil, err
		}
		return k, nil

	default:
		return nil, ErrInvalidKeyFormat
	}
}

func decodeSinglePEMBlock(pemBytes []byte) (*pem.Block, error) {
	if len(pemBytes) == 0 || len(pemBytes) > maxKeyImportBytes {
		return nil, ErrInvalidKeyFormat
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil {
		return nil, ErrInvalidKeyFormat
	}
	if len(block.Headers) > 0 {
		clear(block.Bytes)
		return nil, ErrInvalidKeyFormat
	}
	if extra, _ := pem.Decode(rest); extra != nil {
		clear(block.Bytes)
		clear(extra.Bytes)
		return nil, ErrInvalidKeyFormat
	}
	return block, nil
}

func parseAnyPKCS8DER(der []byte) (crypto.PrivateKey, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, ErrPrivateKey
	}
	body := seq.Bytes

	var version int
	body, err = asn1.Unmarshal(body, &version)
	if err != nil || (version != 0 && version != 1) {
		return nil, ErrPrivateKey
	}
	var algo pkix.AlgorithmIdentifier
	body, err = asn1.Unmarshal(body, &algo)
	if err != nil {
		return nil, ErrPrivateKey
	}
	var privOctet asn1.RawValue
	body, err = asn1.Unmarshal(body, &privOctet)
	if err != nil || privOctet.Class != asn1.ClassUniversal || privOctet.Tag != asn1.TagOctetString || privOctet.IsCompound {
		return nil, ErrPrivateKey
	}

	switch {
	case algo.Algorithm.Equal(oidEd448):
		return parseEd448PKCS8Body(version, algo, privOctet.Bytes, body)
	case algo.Algorithm.Equal(oidRSAEncryption):
		if len(algo.Parameters.FullBytes) != 0 && !bytes.Equal(algo.Parameters.FullBytes, asn1.NullBytes) {
			return nil, ErrPrivateKey
		}
		if err := prevalidateRSAPKCS1DER(privOctet.Bytes); err != nil {
			return nil, err
		}
	case algo.Algorithm.Equal(oidECPublicKey), algo.Algorithm.Equal(oidEd25519):
	default:
		return nil, ErrPrivateKey
	}

	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, ErrPrivateKey
	}
	switch k := parsed.(type) {
	case *ecdsa.PrivateKey:
		if err := validateECDSAPrivateKey(k); err != nil {
			return nil, err
		}
		return k, nil
	case *rsa.PrivateKey:
		if err := validateRSAPrivateKey(k); err != nil {
			clearRSAKey(k)
			return nil, err
		}
		return k, nil
	case ed25519.PrivateKey:
		if err := validateEd25519PrivateKey(k); err != nil {
			clear(k)
			return nil, err
		}
		return k, nil
	default:
		clearCryptoPrivateKey(parsed)
		return nil, ErrPrivateKey
	}
}

// parseEd448PKCS8Body finishes parsing an RFC 8410 / RFC 5958 OneAsymmetricKey for OID 1.3.101.113 (Ed448).
func parseEd448PKCS8Body(version int, algo pkix.AlgorithmIdentifier, outerPriv, body []byte) (ed448.PrivateKey, error) {
	if len(algo.Parameters.FullBytes) != 0 {
		return nil, ErrPrivateKey
	}
	var seed []byte
	innerRest, err := asn1.Unmarshal(outerPriv, &seed)
	if err != nil || len(innerRest) != 0 || len(seed) != ed448.SeedSize {
		clear(seed)
		return nil, ErrPrivateKey
	}
	defer clear(seed)

	priv := ed448.NewKeyFromSeed(seed)
	pub, ok := priv.Public().(ed448.PublicKey)
	if !ok {
		clear(priv)
		return nil, ErrPrivateKey
	}

	// Parse optional RFC 5958 attributes [0] and publicKey [1] (v2 only).
	var seenAttrs, seenPub bool
	for len(body) > 0 {
		var elem asn1.RawValue
		body, err = asn1.Unmarshal(body, &elem)
		if err != nil || elem.Class != asn1.ClassContextSpecific {
			clear(priv)
			return nil, ErrPrivateKey
		}
		switch elem.Tag {
		case 0:
			if seenAttrs || seenPub || !elem.IsCompound {
				clear(priv)
				return nil, ErrPrivateKey
			}
			seenAttrs = true
		case 1:
			if version != 1 || seenPub || elem.IsCompound {
				clear(priv)
				return nil, ErrPrivateKey
			}
			// IMPLICIT BIT STRING: first byte is unused-bits count (must be 0).
			if len(elem.Bytes) != 1+ed448.PublicKeySize || elem.Bytes[0] != 0 || !bytes.Equal(elem.Bytes[1:], pub) {
				clear(priv)
				return nil, ErrPrivateKey
			}
			seenPub = true
		default:
			clear(priv)
			return nil, ErrPrivateKey
		}
	}

	return priv, nil
}

// prevalidateRSAPKCS1DER validates PKCS#1 RSAPrivateKey DER component sizes and bounds on raw
// ASN.1 slices before crypto/x509 allocates big.Int values or runs bigmod.NewModulus / Precompute.
func prevalidateRSAPKCS1DER(der []byte) error {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return ErrPrivateKey
	}
	body := seq.Bytes

	// 1. version INTEGER (0 = two-prime RSA; reject multi-prime version 1 or others).
	var version int
	body, err = asn1.Unmarshal(body, &version)
	if err != nil || version != 0 {
		return ErrPrivateKey
	}

	// 2. modulus INTEGER (n): must be 2048, 3072, or 4096 bits.
	nMag, body, ok := readPositiveASN1IntBytes(body)
	if !ok {
		return ErrPrivateKey
	}
	if len(nMag) > MaxRSABits/8 {
		return ErrWeakKeySize
	}
	nBits := (len(nMag)-1)*8 + bits.Len8(nMag[0])
	if nBits != 2048 && nBits != 3072 && nBits != 4096 {
		return ErrWeakKeySize
	}
	maxBytes := (nBits + 7) / 8

	// 3. publicExponent INTEGER (e): <= 4 bytes, odd, >= 3, <= MaxInt32.
	eMag, body, ok := readPositiveASN1IntBytes(body)
	if !ok || len(eMag) > 4 {
		return ErrPrivateKey
	}
	var eVal uint64
	for _, b := range eMag {
		eVal = (eVal << 8) | uint64(b)
	}
	if eVal < 3 || eVal%2 == 0 || eVal > math.MaxInt32 {
		return ErrPrivateKey
	}

	// 4..6. privateExponent (d), prime1 (p), prime2 (q): each <= maxBytes and in (1, n).
	dMag, body, ok := readPositiveASN1IntBytes(body)
	if !ok || len(dMag) > maxBytes || isAtMostOne(dMag) || cmpUnsignedBytes(dMag, nMag) >= 0 {
		return ErrPrivateKey
	}
	pMag, body, ok := readPositiveASN1IntBytes(body)
	if !ok || len(pMag) > maxBytes || isAtMostOne(pMag) || cmpUnsignedBytes(pMag, nMag) >= 0 {
		return ErrPrivateKey
	}
	qMag, body, ok := readPositiveASN1IntBytes(body)
	if !ok || len(qMag) > maxBytes || isAtMostOne(qMag) || cmpUnsignedBytes(qMag, nMag) >= 0 {
		return ErrPrivateKey
	}

	// Optional CRT parameters (exponent1, exponent2, coefficient).
	// crypto/x509 accepts PKCS#1 keys with all three CRT fields or with none.
	if len(body) == 0 {
		return nil
	}
	dpMag, body, ok := readPositiveASN1IntBytes(body)
	if !ok || len(dpMag) > maxBytes || cmpUnsignedBytes(dpMag, pMag) >= 0 {
		return ErrPrivateKey
	}
	dqMag, body, ok := readPositiveASN1IntBytes(body)
	if !ok || len(dqMag) > maxBytes || cmpUnsignedBytes(dqMag, qMag) >= 0 {
		return ErrPrivateKey
	}
	qinvMag, body, ok := readPositiveASN1IntBytes(body)
	if !ok || len(qinvMag) > maxBytes || cmpUnsignedBytes(qinvMag, pMag) >= 0 {
		return ErrPrivateKey
	}
	if len(body) != 0 {
		return ErrPrivateKey
	}
	return nil
}

// readPositiveASN1IntBytes reads the next DER-encoded strictly positive INTEGER from body
// and returns its canonical unsigned big-endian magnitude bytes (no leading 0x00).
func readPositiveASN1IntBytes(body []byte) (mag []byte, rest []byte, ok bool) {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(body, &raw)
	if err != nil || raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagInteger || raw.IsCompound || len(raw.Bytes) == 0 {
		return nil, nil, false
	}
	b := raw.Bytes
	if b[0]&0x80 != 0 {
		return nil, nil, false
	}
	if len(b) > 1 && b[0] == 0x00 && b[1]&0x80 == 0 {
		return nil, nil, false
	}
	mag = bytes.TrimLeft(b, "\x00")
	if len(mag) == 0 {
		return nil, nil, false
	}
	return mag, rest, true
}

func isAtMostOne(mag []byte) bool {
	return len(mag) == 0 || (len(mag) == 1 && mag[0] <= 1)
}

// cmpUnsignedBytes compares two canonical big-endian unsigned integers (no leading zero bytes).
func cmpUnsignedBytes(a, b []byte) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return bytes.Compare(a, b)
}

func validateECDSAPrivateKey(k *ecdsa.PrivateKey) error {
	if k == nil || (k.Curve != elliptic.P256() && k.Curve != elliptic.P384()) {
		return ErrPrivateKey
	}
	raw, err := k.Bytes()
	if err != nil {
		return ErrPrivateKey
	}
	defer clear(raw)
	rebuilt, err := ecdsa.ParseRawPrivateKey(k.Curve, raw)
	if err != nil {
		return ErrPrivateKey
	}
	wantPub, err := rebuilt.PublicKey.Bytes()
	if err != nil {
		return ErrPrivateKey
	}
	gotPub, err := k.PublicKey.Bytes()
	if err != nil || !bytes.Equal(wantPub, gotPub) {
		return ErrPrivateKey
	}
	return nil
}

func validateRSAPrivateKey(k *rsa.PrivateKey) error {
	if k == nil || k.N == nil {
		return ErrPrivateKey
	}
	bits := k.N.BitLen()
	if bits != 2048 && bits != 3072 && bits != 4096 {
		return ErrWeakKeySize
	}
	if len(k.Primes) != 2 {
		return ErrPrivateKey
	}
	if k.E < 3 || k.E%2 == 0 {
		return ErrPrivateKey
	}
	if err := k.Validate(); err != nil {
		return ErrPrivateKey
	}
	return nil
}

func validateEd25519PrivateKey(k ed25519.PrivateKey) error {
	if len(k) != ed25519.PrivateKeySize {
		return ErrPrivateKey
	}
	rebuilt := ed25519.NewKeyFromSeed(k.Seed())
	defer clear(rebuilt)
	if subtle.ConstantTimeCompare(k, rebuilt) != 1 {
		return ErrPrivateKey
	}
	return nil
}

func validateEd448PrivateKey(k ed448.PrivateKey) error {
	if len(k) != ed448.PrivateKeySize {
		return ErrPrivateKey
	}
	rebuilt := ed448.NewKeyFromSeed(k.Seed())
	defer clear(rebuilt)
	if subtle.ConstantTimeCompare(k, rebuilt) != 1 {
		return ErrPrivateKey
	}
	return nil
}

func clearCryptoPrivateKey(key crypto.PrivateKey) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		clearRSAKey(k)
	case ed25519.PrivateKey:
		clear(k)
	case *ed25519.PrivateKey:
		if k != nil {
			clear(*k)
		}
	case ed448.PrivateKey:
		clear(k)
	case *ed448.PrivateKey:
		if k != nil {
			clear(*k)
		}
	}
}

// ImportPrivateKey imports a DNSSEC private key from PEM (PKCS#8, PBES2 encrypted PKCS#8,
// SEC1 EC PRIVATE KEY, PKCS#1 RSA PRIVATE KEY) or BIND 9 v1.3 (.private) format.
// It validates the algorithm (D-0059), RSA key size (2048/3072/4096), mathematical integrity,
// optional expected public key, and performs a sign+verify cryptographic self-test before returning.
// All temporary secret buffers are zeroed (D-0064).
func ImportPrivateKey(input []byte, opts ImportKeyOptions) (*PrivateKey, error) {
	return importPrivateKeyWithMaxIter(input, opts, pbes2MaxIterations)
}

func importPrivateKeyWithMaxIter(input []byte, opts ImportKeyOptions, maxIter int) (*PrivateKey, error) {
	if len(input) == 0 || len(input) > maxKeyImportBytes {
		return nil, ErrInvalidKeyFormat
	}
	if opts.Algorithm != 0 && !SupportedAlgorithm(opts.Algorithm) {
		return nil, ErrUnsupportedAlgorithm
	}

	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return nil, ErrInvalidKeyFormat
	}

	var (
		pk  *PrivateKey
		err error
	)
	switch {
	case bytes.Contains(trimmed, []byte("-----BEGIN ")):
		pk, err = importPEMPrivateKey(trimmed, opts, maxIter)
	case hasBINDPrivateHeader(trimmed):
		pk, err = importBINDPrivateKey(trimmed, opts)
	default:
		return nil, ErrInvalidKeyFormat
	}
	if err != nil {
		return nil, err
	}

	if len(opts.PublicKey) > 0 {
		expected, err := parseExpectedPublicKey(opts.PublicKey, opts.Zone)
		if err != nil {
			pk.Clear()
			return nil, err
		}
		if expected != pk.Public() {
			pk.Clear()
			return nil, ErrPublicKeyMismatch
		}
	}

	if err := selfTestPrivateKey(pk); err != nil {
		pk.Clear()
		return nil, err
	}
	return pk, nil
}

func importPEMPrivateKey(pemBytes []byte, opts ImportKeyOptions, maxIter int) (*PrivateKey, error) {
	raw, err := parseAnyPrivateKeyPEMWithLimit(pemBytes, opts.Passphrase, maxIter)
	if err != nil {
		return nil, err
	}

	switch k := raw.(type) {
	case *ecdsa.PrivateKey:
		var alg uint8
		switch k.Curve {
		case elliptic.P256():
			alg = AlgECDSAP256SHA256
		case elliptic.P384():
			alg = AlgECDSAP384SHA384
		default:
			return nil, ErrPrivateKey
		}
		if opts.Algorithm != 0 && opts.Algorithm != alg {
			return nil, ErrAlgorithmMismatch
		}
		return newECDSAKey(alg, k)

	case ed25519.PrivateKey:
		defer clear(k)
		if opts.Algorithm != 0 && opts.Algorithm != AlgED25519 {
			return nil, ErrAlgorithmMismatch
		}
		seed := bytes.Clone(k.Seed())
		defer clear(seed)
		return newEd25519Key(seed)

	case ed448.PrivateKey:
		defer clear(k)
		if opts.Algorithm != 0 && opts.Algorithm != AlgED448 {
			return nil, ErrAlgorithmMismatch
		}
		seed := bytes.Clone(k.Seed())
		defer clear(seed)
		return newEd448Key(seed)

	case *rsa.PrivateKey:
		if opts.Algorithm == 0 {
			clearRSAKey(k)
			return nil, ErrAlgorithmRequired
		}
		if !IsRSA(opts.Algorithm) {
			clearRSAKey(k)
			return nil, ErrAlgorithmMismatch
		}
		k.Precompute()
		return newRSAKey(opts.Algorithm, k)

	default:
		clearCryptoPrivateKey(raw)
		return nil, ErrPrivateKey
	}
}

func hasBINDPrivateHeader(data []byte) bool {
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == ';' {
			continue
		}
		return bytes.HasPrefix(line, []byte("Private-key-format:"))
	}
	return false
}

// bindMetadataFields are standard BIND 9 v1.3 timing/lifecycle metadata lines ignored on import.
var bindMetadataFields = map[string]bool{
	"Created":     true,
	"Publish":     true,
	"Activate":    true,
	"Revoke":      true,
	"Inactive":    true,
	"Delete":      true,
	"SyncPublish": true,
	"SyncDelete":  true,
	"DSPublish":   true,
	"Predecessor": true,
	"Successor":   true,
	"MaxTTL":      true,
	"Lifetime":    true,
}

var bindRSAFieldNames = []string{
	"Modulus",
	"PublicExponent",
	"PrivateExponent",
	"Prime1",
	"Prime2",
	"Exponent1",
	"Exponent2",
	"Coefficient",
}

func isBINDRSAField(name string) bool {
	for _, f := range bindRSAFieldNames {
		if name == f {
			return true
		}
	}
	return false
}

func importBINDPrivateKey(data []byte, opts ImportKeyOptions) (*PrivateKey, error) {
	var (
		formatSeen bool
		algSeen    bool
		alg        uint8
	)
	fields := make(map[string][]byte, 8)
	defer func() {
		for _, v := range fields {
			clear(v)
		}
	}()

	for rawLine := range bytes.SplitSeq(data, []byte("\n")) {
		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 || line[0] == ';' {
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			return nil, ErrInvalidKeyFormat
		}
		keyName := string(bytes.TrimSpace(line[:colon]))
		valBytes := bytes.TrimSpace(line[colon+1:])

		switch {
		case keyName == "Private-key-format":
			if formatSeen || string(valBytes) != "v1.3" {
				return nil, ErrInvalidKeyFormat
			}
			formatSeen = true

		case keyName == "Algorithm":
			if algSeen {
				return nil, ErrInvalidKeyFormat
			}
			parsedAlg, err := parseBINDAlgorithm(string(valBytes))
			if err != nil {
				return nil, err
			}
			alg = parsedAlg
			algSeen = true

		case keyName == "PrivateKey" || isBINDRSAField(keyName):
			if _, dup := fields[keyName]; dup {
				return nil, ErrInvalidKeyFormat
			}
			decoded, err := decodeBINDBase64(valBytes)
			if err != nil {
				return nil, ErrInvalidKeyFormat
			}
			fields[keyName] = decoded

		case bindMetadataFields[keyName]:
			continue

		default:
			return nil, ErrInvalidKeyFormat
		}
	}

	if !formatSeen || !algSeen {
		return nil, ErrInvalidKeyFormat
	}
	if opts.Algorithm != 0 && opts.Algorithm != alg {
		return nil, ErrAlgorithmMismatch
	}

	switch alg {
	case AlgECDSAP256SHA256:
		if len(fields) != 1 || len(fields["PrivateKey"]) != 32 {
			return nil, ErrPrivateKey
		}
		ecKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), fields["PrivateKey"])
		if err != nil {
			return nil, ErrPrivateKey
		}
		return newECDSAKey(AlgECDSAP256SHA256, ecKey)

	case AlgECDSAP384SHA384:
		if len(fields) != 1 || len(fields["PrivateKey"]) != 48 {
			return nil, ErrPrivateKey
		}
		ecKey, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), fields["PrivateKey"])
		if err != nil {
			return nil, ErrPrivateKey
		}
		return newECDSAKey(AlgECDSAP384SHA384, ecKey)

	case AlgED25519:
		if len(fields) != 1 || len(fields["PrivateKey"]) != ed25519.SeedSize {
			return nil, ErrPrivateKey
		}
		return newEd25519Key(fields["PrivateKey"])

	case AlgED448:
		if len(fields) != 1 || len(fields["PrivateKey"]) != ed448.SeedSize {
			return nil, ErrPrivateKey
		}
		return newEd448Key(fields["PrivateKey"])

	case AlgRSASHA256, AlgRSASHA512:
		return buildBINDRSAKey(alg, fields)

	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func parseBINDAlgorithm(s string) (uint8, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, ErrInvalidKeyFormat
	}
	// Accept "<num>" or "<num> (<MNEMONIC>)".
	numPart, rest, hasSpace := strings.Cut(s, " ")
	n, err := strconv.Atoi(numPart)
	if err != nil {
		// Fall back to mnemonic-only (e.g. "ECDSAP256SHA256").
		return ParseAlgorithm(s)
	}
	if n < 0 || n > 255 || !SupportedAlgorithm(uint8(n)) {
		return 0, ErrUnsupportedAlgorithm
	}
	alg := uint8(n)
	if hasSpace {
		rest = strings.TrimSpace(rest)
		if !strings.HasPrefix(rest, "(") || !strings.HasSuffix(rest, ")") {
			return 0, ErrInvalidKeyFormat
		}
		mnemonic := strings.TrimSpace(rest[1 : len(rest)-1])
		if mnemonic == "" {
			return 0, ErrInvalidKeyFormat
		}
		mAlg, err := ParseAlgorithm(mnemonic)
		if err != nil || mAlg != alg {
			return 0, ErrAlgorithmMismatch
		}
	}
	return alg, nil
}

func decodeBINDBase64(raw []byte) ([]byte, error) {
	// Strip ASCII spaces/tabs that may appear in formatted Base64 values.
	clean := make([]byte, 0, len(raw))
	defer clear(clean)
	for _, b := range raw {
		if b == ' ' || b == '\t' {
			continue
		}
		clean = append(clean, b)
	}
	if len(clean) == 0 {
		return nil, ErrInvalidKeyFormat
	}
	dst := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
	n, err := base64.StdEncoding.Strict().Decode(dst, clean)
	if err != nil || n == 0 {
		clear(dst)
		return nil, ErrInvalidKeyFormat
	}
	out := bytes.Clone(dst[:n])
	clear(dst)
	return out, nil
}

func buildBINDRSAKey(alg uint8, fields map[string][]byte) (*PrivateKey, error) {
	if _, hasPriv := fields["PrivateKey"]; hasPriv || len(fields) != len(bindRSAFieldNames) {
		return nil, ErrPrivateKey
	}
	trimmed := make(map[string][]byte, len(bindRSAFieldNames))
	for _, name := range bindRSAFieldNames {
		v := bytes.TrimLeft(fields[name], "\x00")
		if len(v) == 0 {
			return nil, ErrPrivateKey
		}
		trimmed[name] = v
	}

	eMag := trimmed["PublicExponent"]
	if len(eMag) > 4 {
		return nil, ErrPrivateKey
	}
	var eVal uint64
	for _, b := range eMag {
		eVal = (eVal << 8) | uint64(b)
	}
	if eVal < 3 || eVal%2 == 0 || eVal > math.MaxInt32 {
		return nil, ErrPrivateKey
	}

	nMag := trimmed["Modulus"]
	if len(nMag) > MaxRSABits/8 {
		return nil, ErrWeakKeySize
	}
	nBits := (len(nMag)-1)*8 + bits.Len8(nMag[0])
	if nBits != 2048 && nBits != 3072 && nBits != 4096 {
		return nil, ErrWeakKeySize
	}
	maxBytes := (nBits + 7) / 8

	dMag := trimmed["PrivateExponent"]
	pMag := trimmed["Prime1"]
	qMag := trimmed["Prime2"]
	dpMag := trimmed["Exponent1"]
	dqMag := trimmed["Exponent2"]
	qinvMag := trimmed["Coefficient"]

	for _, mag := range [][]byte{dMag, pMag, qMag, dpMag, dqMag, qinvMag} {
		if len(mag) > maxBytes {
			return nil, ErrPrivateKey
		}
	}
	// Validate strict RSA component bounds before big.Int allocation / Validate() / Precompute()
	// so oversized or out-of-range fields cannot trigger O(n^3) CPU DoS in bigmod.NewModulus.
	if isAtMostOne(dMag) || cmpUnsignedBytes(dMag, nMag) >= 0 ||
		isAtMostOne(pMag) || cmpUnsignedBytes(pMag, nMag) >= 0 ||
		isAtMostOne(qMag) || cmpUnsignedBytes(qMag, nMag) >= 0 ||
		cmpUnsignedBytes(dpMag, pMag) >= 0 ||
		cmpUnsignedBytes(dqMag, qMag) >= 0 ||
		cmpUnsignedBytes(qinvMag, pMag) >= 0 {
		return nil, ErrPrivateKey
	}

	n := new(big.Int).SetBytes(nMag)
	d := new(big.Int).SetBytes(dMag)
	p := new(big.Int).SetBytes(pMag)
	q := new(big.Int).SetBytes(qMag)
	dp := new(big.Int).SetBytes(dpMag)
	dq := new(big.Int).SetBytes(dqMag)
	qinv := new(big.Int).SetBytes(qinvMag)
	defer clearBigInt(dp)
	defer clearBigInt(dq)
	defer clearBigInt(qinv)

	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: n, E: int(eVal)},
		D:         d,
		Primes:    []*big.Int{p, q},
	}
	if err := key.Validate(); err != nil {
		clearRSAKey(key)
		return nil, ErrPrivateKey
	}
	key.Precompute()
	if key.Precomputed.Dp.Cmp(dp) != 0 || key.Precomputed.Dq.Cmp(dq) != 0 || key.Precomputed.Qinv.Cmp(qinv) != 0 {
		clearRSAKey(key)
		return nil, ErrPrivateKey
	}
	return newRSAKey(alg, key)
}

// parseExpectedPublicKey parses either raw wire DNSKEY RDATA or a BIND .key / DNSKEY text record.
// When expectedZone is non-root and the text record carries an explicit owner name (not "@"),
// the owner name must match expectedZone case-insensitively.
func parseExpectedPublicKey(raw []byte, expectedZone dns.Name) (PublicKey, error) {
	if len(raw) == 0 || len(raw) > maxKeyImportBytes {
		return PublicKey{}, ErrPublicKey
	}
	if pk, err := ParsePublicKey(raw); err == nil {
		return pk, nil
	}

	// Parse text form: strip ';' comments, handle optional multiline parentheses.
	var (
		recordLines []string
		buf         strings.Builder
		inParens    bool
	)
	for rawLine := range bytes.SplitSeq(raw, []byte("\n")) {
		line := string(bytes.TrimRight(rawLine, "\r"))
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			line = line[:semi]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for i := range len(line) {
			switch line[i] {
			case '(':
				if inParens {
					return PublicKey{}, ErrPublicKey
				}
				inParens = true
				buf.WriteByte(' ')
			case ')':
				if !inParens {
					return PublicKey{}, ErrPublicKey
				}
				inParens = false
				buf.WriteByte(' ')
			default:
				buf.WriteByte(line[i])
			}
		}
		if inParens {
			buf.WriteByte(' ')
			continue
		}
		if rec := strings.TrimSpace(buf.String()); rec != "" {
			recordLines = append(recordLines, rec)
		}
		buf.Reset()
	}
	if inParens || len(recordLines) != 1 {
		return PublicKey{}, ErrPublicKey
	}

	tokens := strings.Fields(recordLines[0])
	if len(tokens) < 4 {
		return PublicKey{}, ErrPublicKey
	}

	// Find DNSKEY keyword among tokens[1..3] (owner [TTL] [IN] DNSKEY ...).
	rdataStart := 0
	for i := 1; i < len(tokens) && i <= 3; i++ {
		if strings.EqualFold(tokens[i], "DNSKEY") {
			if tokens[0] != "@" {
				owner, err := dns.ParseName(tokens[0])
				if err != nil {
					return PublicKey{}, ErrPublicKey
				}
				if !expectedZone.IsRoot() && !owner.Equal(expectedZone) {
					return PublicKey{}, ErrPublicKeyZoneMismatch
				}
			}
			// Validate optional TTL and class tokens between owner (tokens[0]) and DNSKEY.
			var seenClass, seenTTL bool
			for j := 1; j < i; j++ {
				if strings.EqualFold(tokens[j], "IN") {
					if seenClass {
						return PublicKey{}, ErrPublicKey
					}
					seenClass = true
					continue
				}
				if seenTTL {
					return PublicKey{}, ErrPublicKey
				}
				if _, err := strconv.ParseUint(tokens[j], 10, 32); err != nil {
					return PublicKey{}, ErrPublicKey
				}
				seenTTL = true
			}
			rdataStart = i + 1
			break
		}
	}
	if rdataStart >= len(tokens) {
		return PublicKey{}, ErrPublicKey
	}

	rdataText := strings.Join(tokens[rdataStart:], " ")
	wire, err := dns.ParseData(dns.TypeDNSKEY, rdataText, dns.Name{})
	if err != nil {
		return PublicKey{}, ErrPublicKey
	}
	return ParsePublicKey(wire)
}

var selfTestMessage = []byte("udns-dnssec-key-import-selftest-v1")

// selfTestPrivateKey signs a fixed domain-separated payload with k and verifies the resulting
// signature independently against k.Public().
func selfTestPrivateKey(k *PrivateKey) error {
	if k == nil || k.sign == nil {
		return ErrPrivateKey
	}
	sig, err := k.sign(selfTestMessage)
	if err != nil {
		return ErrPrivateKey
	}
	pub := k.Public()
	raw := []byte(pub.key)

	switch pub.algorithm {
	case AlgECDSAP256SHA256:
		if len(sig) != pointLen {
			return ErrPrivateKey
		}
		ecPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, raw...))
		if err != nil {
			return ErrPrivateKey
		}
		h := sha256.Sum256(selfTestMessage)
		r := new(big.Int).SetBytes(sig[:pointLen/2])
		s := new(big.Int).SetBytes(sig[pointLen/2:])
		if !ecdsa.Verify(ecPub, h[:], r, s) {
			return ErrPrivateKey
		}
		return nil

	case AlgECDSAP384SHA384:
		if len(sig) != point384Len {
			return ErrPrivateKey
		}
		ecPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), append([]byte{4}, raw...))
		if err != nil {
			return ErrPrivateKey
		}
		h := sha512.Sum384(selfTestMessage)
		r := new(big.Int).SetBytes(sig[:point384Len/2])
		s := new(big.Int).SetBytes(sig[point384Len/2:])
		if !ecdsa.Verify(ecPub, h[:], r, s) {
			return ErrPrivateKey
		}
		return nil

	case AlgED25519:
		if !ed25519.Verify(ed25519.PublicKey(raw), selfTestMessage, sig) {
			return ErrPrivateKey
		}
		return nil

	case AlgED448:
		if !ed448.Verify(ed448.PublicKey(raw), selfTestMessage, sig, "") {
			return ErrPrivateKey
		}
		return nil

	case AlgRSASHA256:
		rsaPub, err := parseRSAPublicKey(raw)
		if err != nil {
			return ErrPrivateKey
		}
		h := sha256.Sum256(selfTestMessage)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, h[:], sig); err != nil {
			return ErrPrivateKey
		}
		return nil

	case AlgRSASHA512:
		rsaPub, err := parseRSAPublicKey(raw)
		if err != nil {
			return ErrPrivateKey
		}
		h := sha512.Sum512(selfTestMessage)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA512, h[:], sig); err != nil {
			return ErrPrivateKey
		}
		return nil

	default:
		return ErrUnsupportedAlgorithm
	}
}

// ExportPrivateKey serializes a DNSSEC PrivateKey into ExportPKCS8EncryptedPEM, ExportPKCS8PEM,
// or ExportBINDPrivate format (specs/020 §2, D-0071). Callers must invoke Clear() on the
// returned ExportedKey once done (D-0064).
func ExportPrivateKey(k *PrivateKey, zone dns.Name, format ExportFormat, passphrase []byte) (ExportedKey, error) {
	if k == nil || k.secret == nil || k.sign == nil {
		return ExportedKey{}, ErrPrivateKey
	}
	pub := k.Public()
	if !SupportedAlgorithm(pub.Algorithm()) {
		return ExportedKey{}, ErrUnsupportedAlgorithm
	}

	switch format {
	case ExportPKCS8EncryptedPEM:
		if len(passphrase) < MinExportPassphraseLen {
			return ExportedKey{}, ErrPassphraseTooShort
		}
	case ExportPKCS8PEM, ExportBINDPrivate:
	default:
		return ExportedKey{}, ErrUnsupportedFormat
	}

	ck, err := privateKeyToCrypto(k)
	if err != nil {
		return ExportedKey{}, err
	}
	defer clearCryptoPrivateKey(ck)

	zoneName := zone.Lower().String()
	base := fmt.Sprintf("K%s+%03d+%05d", zoneName, pub.Algorithm(), pub.Tag())

	out := ExportedKey{
		Format:       format,
		Algorithm:    pub.Algorithm(),
		KeyTag:       pub.Tag(),
		KeyBits:      pub.KeyBits(),
		FilenameBase: base,
	}

	switch format {
	case ExportPKCS8EncryptedPEM:
		der, err := MarshalAnyPrivateKeyPKCS8(ck)
		if err != nil {
			return ExportedKey{}, err
		}
		defer clear(der)
		encPEM, err := EncryptPKCS8PEM(der, passphrase)
		if err != nil {
			return ExportedKey{}, err
		}
		out.PrivatePEM = encPEM
		return out, nil

	case ExportPKCS8PEM:
		der, err := MarshalAnyPrivateKeyPKCS8(ck)
		if err != nil {
			return ExportedKey{}, err
		}
		defer clear(der)
		out.PrivatePEM = pem.EncodeToMemory(&pem.Block{
			Type:  pemTypePrivateKey,
			Bytes: der,
		})
		return out, nil

	case ExportBINDPrivate:
		privBytes, err := marshalBINDPrivate(pub.Algorithm(), ck)
		if err != nil {
			return ExportedKey{}, err
		}
		var pubLine []byte
		pubLine = append(pubLine, zoneName...)
		pubLine = append(pubLine, " IN DNSKEY "...)
		pubLine = dns.AppendData(pubLine, dns.TypeDNSKEY, pub.AppendData(nil))
		pubLine = append(pubLine, '\n')
		out.PrivatePEM = privBytes
		out.PublicPEM = pubLine
		return out, nil

	default:
		return ExportedKey{}, ErrUnsupportedFormat
	}
}

func privateKeyToCrypto(k *PrivateKey) (crypto.PrivateKey, error) {
	sec := k.Secret()
	defer clear(sec)

	pub := k.Public()
	switch pub.Algorithm() {
	case AlgECDSAP256SHA256:
		ecKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), sec)
		if err != nil {
			return nil, ErrPrivateKey
		}
		point, err := ecKey.PublicKey.Bytes()
		if err != nil || len(point) != 1+pointLen || string(point[1:]) != pub.key {
			return nil, ErrPrivateKey
		}
		return ecKey, nil

	case AlgECDSAP384SHA384:
		ecKey, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), sec)
		if err != nil {
			return nil, ErrPrivateKey
		}
		point, err := ecKey.PublicKey.Bytes()
		if err != nil || len(point) != 1+point384Len || string(point[1:]) != pub.key {
			return nil, ErrPrivateKey
		}
		return ecKey, nil

	case AlgED25519:
		if len(sec) != ed25519.SeedSize {
			return nil, ErrPrivateKey
		}
		if isAllZero(sec) {
			if _, err := k.sign(nil); err != nil {
				return nil, ErrPrivateKey
			}
		}
		priv := ed25519.NewKeyFromSeed(sec)
		derived, ok := priv.Public().(ed25519.PublicKey)
		if !ok || string(derived) != pub.key {
			clear(priv)
			return nil, ErrPrivateKey
		}
		return priv, nil

	case AlgED448:
		if len(sec) != ed448.SeedSize {
			return nil, ErrPrivateKey
		}
		if isAllZero(sec) {
			if _, err := k.sign(nil); err != nil {
				return nil, ErrPrivateKey
			}
		}
		priv := ed448.NewKeyFromSeed(sec)
		derived, ok := priv.Public().(ed448.PublicKey)
		if !ok || string(derived) != pub.key {
			clear(priv)
			return nil, ErrPrivateKey
		}
		return priv, nil

	case AlgRSASHA256, AlgRSASHA512:
		rsaKey, err := x509.ParsePKCS1PrivateKey(sec)
		if err != nil {
			return nil, ErrPrivateKey
		}
		if err := validateRSAPrivateKey(rsaKey); err != nil {
			clearRSAKey(rsaKey)
			return nil, err
		}
		if string(encodeRSAPublicKey(&rsaKey.PublicKey)) != pub.key {
			clearRSAKey(rsaKey)
			return nil, ErrPrivateKey
		}
		rsaKey.Precompute()
		return rsaKey, nil

	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func marshalBINDPrivate(alg uint8, ck crypto.PrivateKey) ([]byte, error) {
	// Pre-allocate enough capacity so appends never reallocate and leave unzeroed copies
	// of private key material on the heap (D-0064).
	initCap := 512
	if IsRSA(alg) {
		initCap = 8192
	}
	out := make([]byte, 0, initCap)
	out = append(out, "Private-key-format: v1.3\nAlgorithm: "...)
	out = strconv.AppendUint(out, uint64(alg), 10)
	out = append(out, " ("...)
	out = append(out, AlgorithmName(alg)...)
	out = append(out, ")\n"...)

	appendField := func(name string, raw []byte) {
		out = append(out, name...)
		out = append(out, ": "...)
		out = base64.StdEncoding.AppendEncode(out, raw)
		out = append(out, '\n')
	}

	switch alg {
	case AlgECDSAP256SHA256, AlgECDSAP384SHA384:
		ecKey, ok := ck.(*ecdsa.PrivateKey)
		if !ok {
			clear(out)
			return nil, ErrPrivateKey
		}
		raw, err := ecKey.Bytes()
		if err != nil {
			clear(out)
			return nil, ErrPrivateKey
		}
		defer clear(raw)
		appendField("PrivateKey", raw)
		return out, nil

	case AlgED25519:
		edKey, ok := ck.(ed25519.PrivateKey)
		if !ok {
			clear(out)
			return nil, ErrPrivateKey
		}
		seed := bytes.Clone(edKey.Seed())
		defer clear(seed)
		appendField("PrivateKey", seed)
		return out, nil

	case AlgED448:
		edKey, ok := ck.(ed448.PrivateKey)
		if !ok {
			clear(out)
			return nil, ErrPrivateKey
		}
		seed := bytes.Clone(edKey.Seed())
		defer clear(seed)
		appendField("PrivateKey", seed)
		return out, nil

	case AlgRSASHA256, AlgRSASHA512:
		rsaKey, ok := ck.(*rsa.PrivateKey)
		if !ok || len(rsaKey.Primes) != 2 {
			clear(out)
			return nil, ErrPrivateKey
		}
		rsaKey.Precompute()
		appendBigInt := func(name string, v *big.Int) {
			b := v.Bytes()
			defer clear(b)
			appendField(name, b)
		}
		appendBigInt("Modulus", rsaKey.N)
		appendBigInt("PublicExponent", big.NewInt(int64(rsaKey.E)))
		appendBigInt("PrivateExponent", rsaKey.D)
		appendBigInt("Prime1", rsaKey.Primes[0])
		appendBigInt("Prime2", rsaKey.Primes[1])
		appendBigInt("Exponent1", rsaKey.Precomputed.Dp)
		appendBigInt("Exponent2", rsaKey.Precomputed.Dq)
		appendBigInt("Coefficient", rsaKey.Precomputed.Qinv)
		return out, nil

	default:
		clear(out)
		return nil, ErrUnsupportedAlgorithm
	}
}
