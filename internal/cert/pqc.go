package cert

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/cloudflare/circl/dh/x448"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/kem/xwing"
	"github.com/cloudflare/circl/sign/ed448"
	circlmldsa44 "github.com/cloudflare/circl/sign/mldsa/mldsa44"
	circlmldsa65 "github.com/cloudflare/circl/sign/mldsa/mldsa65"
	circlmldsa87 "github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

// AsymmetricAlgorithm identifies a supported classical or post-quantum asymmetric key algorithm
// (specs/025 §1, specs/acme-providers/pqc-x509-openssl.md, D-0074).
type AsymmetricAlgorithm string

const (
	// ML-DSA (FIPS 204, RFC 9881).
	AlgMLDSA44 AsymmetricAlgorithm = "ml-dsa-44"
	AlgMLDSA65 AsymmetricAlgorithm = "ml-dsa-65"
	AlgMLDSA87 AsymmetricAlgorithm = "ml-dsa-87"

	// SLH-DSA Pure (FIPS 205, RFC 9909) — all 12 parameter sets.
	AlgSLHDSASHA2128s  AsymmetricAlgorithm = "slh-dsa-sha2-128s"
	AlgSLHDSASHA2128f  AsymmetricAlgorithm = "slh-dsa-sha2-128f"
	AlgSLHDSASHA2192s  AsymmetricAlgorithm = "slh-dsa-sha2-192s"
	AlgSLHDSASHA2192f  AsymmetricAlgorithm = "slh-dsa-sha2-192f"
	AlgSLHDSASHA2256s  AsymmetricAlgorithm = "slh-dsa-sha2-256s"
	AlgSLHDSASHA2256f  AsymmetricAlgorithm = "slh-dsa-sha2-256f"
	AlgSLHDSASHAKE128s AsymmetricAlgorithm = "slh-dsa-shake-128s"
	AlgSLHDSASHAKE128f AsymmetricAlgorithm = "slh-dsa-shake-128f"
	AlgSLHDSASHAKE192s AsymmetricAlgorithm = "slh-dsa-shake-192s"
	AlgSLHDSASHAKE192f AsymmetricAlgorithm = "slh-dsa-shake-192f"
	AlgSLHDSASHAKE256s AsymmetricAlgorithm = "slh-dsa-shake-256s"
	AlgSLHDSASHAKE256f AsymmetricAlgorithm = "slh-dsa-shake-256f"

	// Composite ML-DSA (RFC 10073) — all 18 official combinations (1.3.6.1.5.5.7.6.37..54).
	AlgCompositeMLDSA44RSA2048PSS          AsymmetricAlgorithm = "mldsa44-rsa2048-pss-sha256"
	AlgCompositeMLDSA44RSA2048PKCS15       AsymmetricAlgorithm = "mldsa44-rsa2048-pkcs15-sha256"
	AlgCompositeMLDSA44Ed25519             AsymmetricAlgorithm = "mldsa44-ed25519-sha512"
	AlgCompositeMLDSA44ECDSAP256           AsymmetricAlgorithm = "mldsa44-ecdsa-p256-sha256"
	AlgCompositeMLDSA65RSA3072PSS          AsymmetricAlgorithm = "mldsa65-rsa3072-pss-sha512"
	AlgCompositeMLDSA65RSA3072PKCS15       AsymmetricAlgorithm = "mldsa65-rsa3072-pkcs15-sha512"
	AlgCompositeMLDSA65RSA4096PSS          AsymmetricAlgorithm = "mldsa65-rsa4096-pss-sha512"
	AlgCompositeMLDSA65RSA4096PKCS15       AsymmetricAlgorithm = "mldsa65-rsa4096-pkcs15-sha512"
	AlgCompositeMLDSA65ECDSAP256           AsymmetricAlgorithm = "mldsa65-ecdsa-p256-sha512"
	AlgCompositeMLDSA65ECDSAP384           AsymmetricAlgorithm = "mldsa65-ecdsa-p384-sha512"
	AlgCompositeMLDSA65ECDSABrainpoolP256r AsymmetricAlgorithm = "mldsa65-ecdsa-brainpoolp256r1-sha512"
	AlgCompositeMLDSA65Ed25519             AsymmetricAlgorithm = "mldsa65-ed25519-sha512"
	AlgCompositeMLDSA87ECDSAP384           AsymmetricAlgorithm = "mldsa87-ecdsa-p384-sha512"
	AlgCompositeMLDSA87ECDSABrainpoolP384r AsymmetricAlgorithm = "mldsa87-ecdsa-brainpoolp384r1-sha512"
	AlgCompositeMLDSA87Ed448               AsymmetricAlgorithm = "mldsa87-ed448-shake256"
	AlgCompositeMLDSA87RSA3072PSS          AsymmetricAlgorithm = "mldsa87-rsa3072-pss-sha512"
	AlgCompositeMLDSA87RSA4096PSS          AsymmetricAlgorithm = "mldsa87-rsa4096-pss-sha512"
	AlgCompositeMLDSA87ECDSAP521           AsymmetricAlgorithm = "mldsa87-ecdsa-p521-sha512"

	// ML-KEM (FIPS 203, RFC 9935) + X-Wing hybrid KEM.
	AlgMLKEM512  AsymmetricAlgorithm = "ml-kem-512"
	AlgMLKEM768  AsymmetricAlgorithm = "ml-kem-768"
	AlgMLKEM1024 AsymmetricAlgorithm = "ml-kem-1024"
	AlgXWing     AsymmetricAlgorithm = "xwing"

	// RSA (RFC 8017). Shortcut "rsa" normalizes to AlgRSA4096.
	AlgRSA2048  AsymmetricAlgorithm = "rsa-2048"
	AlgRSA3072  AsymmetricAlgorithm = "rsa-3072"
	AlgRSA4096  AsymmetricAlgorithm = "rsa-4096"
	AlgRSA8192  AsymmetricAlgorithm = "rsa-8192"
	AlgRSA16384 AsymmetricAlgorithm = "rsa-16384"

	// ECDSA NIST + Brainpool (RFC 5480, RFC 5639).
	AlgECDSAP224       AsymmetricAlgorithm = "ecdsa-p224"
	AlgECDSAP256       AsymmetricAlgorithm = "ecdsa-p256"
	AlgECDSAP384       AsymmetricAlgorithm = "ecdsa-p384"
	AlgECDSAP521       AsymmetricAlgorithm = "ecdsa-p521"
	AlgBrainpoolP256r1 AsymmetricAlgorithm = "brainpoolp256r1"
	AlgBrainpoolP384r1 AsymmetricAlgorithm = "brainpoolp384r1"
	AlgBrainpoolP512r1 AsymmetricAlgorithm = "brainpoolp512r1"

	// EdDSA (RFC 8032, RFC 8410).
	AlgEd25519 AsymmetricAlgorithm = "ed25519"
	AlgEd448   AsymmetricAlgorithm = "ed448"

	// XDH (RFC 7748, RFC 8410).
	AlgX25519 AsymmetricAlgorithm = "x25519"
	AlgX448   AsymmetricAlgorithm = "x448"
)

// PQCKeyFormat selects how ML-DSA and ML-KEM private keys are encoded inside PKCS#8
// (RFC 9881 §6, RFC 9935 §6, OpenSSL 3.5+ seed-only / priv-only / seed-priv).
type PQCKeyFormat string

const (
	PQCFormatSeed     PQCKeyFormat = "seed"
	PQCFormatExpanded PQCKeyFormat = "expanded"
	PQCFormatBoth     PQCKeyFormat = "both"
)

// AlgorithmInfo describes static properties of a supported asymmetric algorithm.
type AlgorithmInfo struct {
	Algorithm   AsymmetricAlgorithm
	Family      string
	OID         asn1.ObjectIdentifier
	KeyBits     int
	CanSign     bool
	PostQuantum bool
	Hybrid      bool
	RFC         string
}

// GenerateKeyOptions configures GenerateAsymmetricKey.
type GenerateKeyOptions struct {
	// AllowRSA16384Generate must be true to generate 16384-bit RSA keys (specs/025 §1).
	// Importing pre-existing RSA-16384 keys is always allowed regardless of this flag.
	AllowRSA16384Generate bool
}

// ExportKeyOptions configures MarshalPrivateKeyPEM.
type ExportKeyOptions struct {
	// Encrypted requests PBES2 AES-256-GCM "ENCRYPTED PRIVATE KEY" PEM output
	// (requires Passphrase of at least 12 bytes). When false and Passphrase is empty,
	// outputs plaintext PKCS#8 "PRIVATE KEY" PEM (default per specs/025 §8).
	Encrypted  bool
	Passphrase []byte
	// PQCFormat selects ML-DSA / ML-KEM PKCS#8 CHOICE encoding: "seed" (default),
	// "expanded", or "both". Ignored for non-ML-DSA/ML-KEM algorithms.
	PQCFormat PQCKeyFormat
}

// Errors returned by the asymmetric PQC crypto suite. Never include private material.
var (
	ErrUnsupportedAlgorithm  = errors.New("cert: unsupported asymmetric algorithm")
	ErrCannotSign            = errors.New("cert: algorithm cannot sign CSRs or messages")
	ErrRSA16384Disallowed    = errors.New("cert: generating rsa-16384 keys is disabled (set keys.allow_rsa_16384_generate: true)")
	ErrInvalidKey            = errors.New("cert: invalid or malformed asymmetric key")
	ErrPQCSeedExpandedDiverg = errors.New("cert: PKCS#8 both format mismatch: KeyGen(seed) does not match expandedKey")
	ErrPQCSeedMissing        = errors.New("cert: key was imported as expandedKey-only and has no seed for seed/both export")
	ErrInvalidPQCFormat      = errors.New("cert: invalid PQC key format; use seed, expanded or both")
	ErrInvalidCSR            = errors.New("cert: invalid or unverifiable PKCS#10 CSR")
)

// Standard ASN.1 OIDs for classical, OpenSSL and PQC algorithms.
var (
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECPublicKey   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidCurveP224     = asn1.ObjectIdentifier{1, 3, 132, 0, 33}
	oidCurveP256     = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidCurveP384     = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidCurveP521     = asn1.ObjectIdentifier{1, 3, 132, 0, 35}

	// RFC 5639 Brainpool standard curves.
	oidBrainpoolP256r1 = asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}
	oidBrainpoolP384r1 = asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 11}
	oidBrainpoolP512r1 = asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 13}

	// RFC 8410 Edwards / Montgomery.
	oidX25519  = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidX448    = asn1.ObjectIdentifier{1, 3, 101, 111}
	oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448   = asn1.ObjectIdentifier{1, 3, 101, 113}

	// RFC 9881 ML-DSA (NIST CSOR 2.16.840.1.101.3.4.3.17..19).
	oidMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

	// RFC 9909 Pure SLH-DSA (NIST CSOR 2.16.840.1.101.3.4.3.20..31).
	oidSLHDSASHA2128s  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}
	oidSLHDSASHA2128f  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21}
	oidSLHDSASHA2192s  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 22}
	oidSLHDSASHA2192f  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 23}
	oidSLHDSASHA2256s  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 24}
	oidSLHDSASHA2256f  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 25}
	oidSLHDSASHAKE128s = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 26}
	oidSLHDSASHAKE128f = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 27}
	oidSLHDSASHAKE192s = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 28}
	oidSLHDSASHAKE192f = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 29}
	oidSLHDSASHAKE256s = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 30}
	oidSLHDSASHAKE256f = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}

	// RFC 9935 ML-KEM (NIST CSOR 2.16.840.1.101.3.4.4.1..3) + X-Wing.
	oidMLKEM512  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	oidMLKEM768  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
	oidXWing     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62253, 25722}

	// RFC 10073 Composite ML-DSA (1.3.6.1.5.5.7.6.37..54).
	oidComp37 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 37}
	oidComp38 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 38}
	oidComp39 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 39}
	oidComp40 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 40}
	oidComp41 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 41}
	oidComp42 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 42}
	oidComp43 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 43}
	oidComp44 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 44}
	oidComp45 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 45}
	oidComp46 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 46}
	oidComp47 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 47}
	oidComp48 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 48}
	oidComp49 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 49}
	oidComp50 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 50}
	oidComp51 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 51}
	oidComp52 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 52}
	oidComp53 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 53}
	oidComp54 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 54}
)

var algorithmCatalog = []AlgorithmInfo{
	// ML-DSA
	{Algorithm: AlgMLDSA44, Family: "ml-dsa", OID: oidMLDSA44, KeyBits: 128, CanSign: true, PostQuantum: true, RFC: "RFC 9881"},
	{Algorithm: AlgMLDSA65, Family: "ml-dsa", OID: oidMLDSA65, KeyBits: 192, CanSign: true, PostQuantum: true, RFC: "RFC 9881"},
	{Algorithm: AlgMLDSA87, Family: "ml-dsa", OID: oidMLDSA87, KeyBits: 256, CanSign: true, PostQuantum: true, RFC: "RFC 9881"},

	// SLH-DSA (12 Pure variants)
	{Algorithm: AlgSLHDSASHA2128s, Family: "slh-dsa", OID: oidSLHDSASHA2128s, KeyBits: 128, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHA2128f, Family: "slh-dsa", OID: oidSLHDSASHA2128f, KeyBits: 128, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHA2192s, Family: "slh-dsa", OID: oidSLHDSASHA2192s, KeyBits: 192, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHA2192f, Family: "slh-dsa", OID: oidSLHDSASHA2192f, KeyBits: 192, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHA2256s, Family: "slh-dsa", OID: oidSLHDSASHA2256s, KeyBits: 256, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHA2256f, Family: "slh-dsa", OID: oidSLHDSASHA2256f, KeyBits: 256, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHAKE128s, Family: "slh-dsa", OID: oidSLHDSASHAKE128s, KeyBits: 128, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHAKE128f, Family: "slh-dsa", OID: oidSLHDSASHAKE128f, KeyBits: 128, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHAKE192s, Family: "slh-dsa", OID: oidSLHDSASHAKE192s, KeyBits: 192, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHAKE192f, Family: "slh-dsa", OID: oidSLHDSASHAKE192f, KeyBits: 192, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHAKE256s, Family: "slh-dsa", OID: oidSLHDSASHAKE256s, KeyBits: 256, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},
	{Algorithm: AlgSLHDSASHAKE256f, Family: "slh-dsa", OID: oidSLHDSASHAKE256f, KeyBits: 256, CanSign: true, PostQuantum: true, RFC: "RFC 9909"},

	// Composite ML-DSA (18 RFC 10073 combinations)
	{Algorithm: AlgCompositeMLDSA44RSA2048PSS, Family: "composite-ml-dsa", OID: oidComp37, KeyBits: 128, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA44RSA2048PKCS15, Family: "composite-ml-dsa", OID: oidComp38, KeyBits: 128, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA44Ed25519, Family: "composite-ml-dsa", OID: oidComp39, KeyBits: 128, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA44ECDSAP256, Family: "composite-ml-dsa", OID: oidComp40, KeyBits: 128, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA65RSA3072PSS, Family: "composite-ml-dsa", OID: oidComp41, KeyBits: 192, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA65RSA3072PKCS15, Family: "composite-ml-dsa", OID: oidComp42, KeyBits: 192, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA65RSA4096PSS, Family: "composite-ml-dsa", OID: oidComp43, KeyBits: 192, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA65RSA4096PKCS15, Family: "composite-ml-dsa", OID: oidComp44, KeyBits: 192, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA65ECDSAP256, Family: "composite-ml-dsa", OID: oidComp45, KeyBits: 192, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA65ECDSAP384, Family: "composite-ml-dsa", OID: oidComp46, KeyBits: 192, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA65ECDSABrainpoolP256r, Family: "composite-ml-dsa", OID: oidComp47, KeyBits: 192, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA65Ed25519, Family: "composite-ml-dsa", OID: oidComp48, KeyBits: 192, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA87ECDSAP384, Family: "composite-ml-dsa", OID: oidComp49, KeyBits: 256, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA87ECDSABrainpoolP384r, Family: "composite-ml-dsa", OID: oidComp50, KeyBits: 256, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA87Ed448, Family: "composite-ml-dsa", OID: oidComp51, KeyBits: 256, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA87RSA3072PSS, Family: "composite-ml-dsa", OID: oidComp52, KeyBits: 256, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA87RSA4096PSS, Family: "composite-ml-dsa", OID: oidComp53, KeyBits: 256, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},
	{Algorithm: AlgCompositeMLDSA87ECDSAP521, Family: "composite-ml-dsa", OID: oidComp54, KeyBits: 256, CanSign: true, PostQuantum: true, Hybrid: true, RFC: "RFC 10073"},

	// ML-KEM & X-Wing (non-signing)
	{Algorithm: AlgMLKEM512, Family: "ml-kem", OID: oidMLKEM512, KeyBits: 128, CanSign: false, PostQuantum: true, RFC: "RFC 9935"},
	{Algorithm: AlgMLKEM768, Family: "ml-kem", OID: oidMLKEM768, KeyBits: 192, CanSign: false, PostQuantum: true, RFC: "RFC 9935"},
	{Algorithm: AlgMLKEM1024, Family: "ml-kem", OID: oidMLKEM1024, KeyBits: 256, CanSign: false, PostQuantum: true, RFC: "RFC 9935"},
	{Algorithm: AlgXWing, Family: "xwing", OID: oidXWing, KeyBits: 192, CanSign: false, PostQuantum: true, Hybrid: true, RFC: "draft-connolly-cfrg-xwing-kem"},

	// RSA
	{Algorithm: AlgRSA2048, Family: "rsa", OID: oidRSAEncryption, KeyBits: 2048, CanSign: true, RFC: "RFC 8017"},
	{Algorithm: AlgRSA3072, Family: "rsa", OID: oidRSAEncryption, KeyBits: 3072, CanSign: true, RFC: "RFC 8017"},
	{Algorithm: AlgRSA4096, Family: "rsa", OID: oidRSAEncryption, KeyBits: 4096, CanSign: true, RFC: "RFC 8017"},
	{Algorithm: AlgRSA8192, Family: "rsa", OID: oidRSAEncryption, KeyBits: 8192, CanSign: true, RFC: "RFC 8017"},
	{Algorithm: AlgRSA16384, Family: "rsa", OID: oidRSAEncryption, KeyBits: 16384, CanSign: true, RFC: "RFC 8017"},

	// ECDSA NIST + Brainpool
	{Algorithm: AlgECDSAP224, Family: "ecdsa", OID: oidCurveP224, KeyBits: 224, CanSign: true, RFC: "RFC 5480"},
	{Algorithm: AlgECDSAP256, Family: "ecdsa", OID: oidCurveP256, KeyBits: 256, CanSign: true, RFC: "RFC 5480"},
	{Algorithm: AlgECDSAP384, Family: "ecdsa", OID: oidCurveP384, KeyBits: 384, CanSign: true, RFC: "RFC 5480"},
	{Algorithm: AlgECDSAP521, Family: "ecdsa", OID: oidCurveP521, KeyBits: 521, CanSign: true, RFC: "RFC 5480"},
	{Algorithm: AlgBrainpoolP256r1, Family: "ecdsa", OID: oidBrainpoolP256r1, KeyBits: 256, CanSign: false, RFC: "RFC 5639"},
	{Algorithm: AlgBrainpoolP384r1, Family: "ecdsa", OID: oidBrainpoolP384r1, KeyBits: 384, CanSign: false, RFC: "RFC 5639"},
	{Algorithm: AlgBrainpoolP512r1, Family: "ecdsa", OID: oidBrainpoolP512r1, KeyBits: 512, CanSign: false, RFC: "RFC 5639"},

	// EdDSA
	{Algorithm: AlgEd25519, Family: "eddsa", OID: oidEd25519, KeyBits: 256, CanSign: true, RFC: "RFC 8410"},
	{Algorithm: AlgEd448, Family: "eddsa", OID: oidEd448, KeyBits: 448, CanSign: true, RFC: "RFC 8410"},

	// XDH (non-signing)
	{Algorithm: AlgX25519, Family: "xdh", OID: oidX25519, KeyBits: 256, CanSign: false, RFC: "RFC 8410"},
	{Algorithm: AlgX448, Family: "xdh", OID: oidX448, KeyBits: 448, CanSign: false, RFC: "RFC 8410"},
}

var algorithmByName = func() map[AsymmetricAlgorithm]AlgorithmInfo {
	m := make(map[AsymmetricAlgorithm]AlgorithmInfo, len(algorithmCatalog))
	for _, info := range algorithmCatalog {
		m[info.Algorithm] = info
	}
	return m
}()

// ListAlgorithms returns a copy of the complete classical + PQC algorithm catalog.
func ListAlgorithms() []AlgorithmInfo {
	out := make([]AlgorithmInfo, len(algorithmCatalog))
	copy(out, algorithmCatalog)
	return out
}

// LookupAlgorithm returns static metadata for alg.
func LookupAlgorithm(alg AsymmetricAlgorithm) (AlgorithmInfo, bool) {
	info, ok := algorithmByName[alg]
	return info, ok
}

// NormalizeAlgorithmName resolves user input (case-insensitive, including "rsa" -> "rsa-4096")
// to a canonical AsymmetricAlgorithm.
func NormalizeAlgorithmName(name string) (AsymmetricAlgorithm, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "rsa" {
		return AlgRSA4096, nil
	}
	alg := AsymmetricAlgorithm(n)
	if _, ok := algorithmByName[alg]; !ok {
		return "", ErrUnsupportedAlgorithm
	}
	return alg, nil
}

// ResolveAutoLeafAlgorithm selects the default leaf certificate key algorithm for "auto"
// (specs/025 §1): ml-dsa-65 when the ACME profile declares PQC leaf support, or ecdsa-p384
// for public WebPKI profiles.
func ResolveAutoLeafAlgorithm(profilePQC bool) AsymmetricAlgorithm {
	if profilePQC {
		return AlgMLDSA65
	}
	return AlgECDSAP384
}

// ResolveAutoAccountAlgorithm selects the default ACME account key algorithm for "auto"
// (specs/025 §1): the requested ML-DSA algorithm (defaulting to ml-dsa-65 when pqcAlg is "pqc")
// on providers supporting RFC 9964 JWS ML-DSA, or ecdsa-p384 otherwise.
func ResolveAutoAccountAlgorithm(pqcAlg string) AsymmetricAlgorithm {
	switch strings.ToLower(strings.TrimSpace(pqcAlg)) {
	case "ml-dsa-44", "mldsa44":
		return AlgMLDSA44
	case "ml-dsa-65", "mldsa65", "pqc", "true":
		return AlgMLDSA65
	case "ml-dsa-87", "mldsa87":
		return AlgMLDSA87
	default:
		return AlgECDSAP384
	}
}

// AsymmetricKey holds a validated classical or post-quantum asymmetric key pair.
// Call Clear() after use to zero all private key material in memory (D-0064).
type AsymmetricKey struct {
	Algorithm AsymmetricAlgorithm
	info      AlgorithmInfo
	spkiDER   []byte

	// Classical / stdlib keys.
	rsaKey     *rsa.PrivateKey
	ecdsaKey   *ecdsa.PrivateKey
	ed25519Key ed25519.PrivateKey
	ed448Key   ed448.PrivateKey
	x25519Key  *ecdh.PrivateKey
	x448Priv   []byte // 56 bytes
	x448Pub    []byte // 56 bytes

	// Brainpool key (RFC 5639).
	brainpoolCurve *weierstrassCurve
	brainpoolD     *big.Int
	brainpoolPub   []byte // uncompressed 0x04 || X || Y

	// ML-DSA (Go 1.27 crypto/mldsa when seed is present; circl when expandedKey-only).
	mldsaKey      *mldsa.PrivateKey
	mldsaSeed     []byte // 32 bytes (nil if expandedKey-only)
	mldsaExpanded []byte // 2560/4032/4896 bytes
	mldsaPubBytes []byte // 1312/1952/2592 bytes

	// SLH-DSA (circl/sign/slhdsa).
	slhdsaID   slhdsa.ID
	slhdsaPriv *slhdsa.PrivateKey
	slhdsaRaw  []byte // raw 64/96/128 bytes
	slhdsaPub  []byte // raw 32/48/64 bytes

	// ML-KEM (Go stdlib 768/1024 + circl 512/768/1024).
	mlkemSeed     []byte // 64 bytes (nil if expandedKey-only)
	mlkemExpanded []byte // 1632/2400/3168 bytes
	mlkemPub      []byte // 800/1184/1568 bytes

	// X-Wing (circl/kem/xwing).
	xwingSeed []byte // 32 bytes
	xwingPub  []byte // 1216 bytes

	// Composite ML-DSA (RFC 10073).
	compSpec      *compositeSpec
	compMLDSASeed []byte // 32 bytes
	compMLDSAKey  *mldsa.PrivateKey
	compTradKey   *AsymmetricKey
}

// Info returns static algorithm metadata for k.
func (k *AsymmetricKey) Info() AlgorithmInfo { return k.info }

// SPKIDER returns a copy of the DER-encoded SubjectPublicKeyInfo for k.
func (k *AsymmetricKey) SPKIDER() []byte { return bytes.Clone(k.spkiDER) }

// PublicKeySHA256Hex returns the lowercase hex SHA-256 digest of k's SPKI DER.
func (k *AsymmetricKey) PublicKeySHA256Hex() string { return PublicKeySHA256(k.spkiDER) }

// String returns non-sensitive metadata so fmt never prints secret key material.
func (k *AsymmetricKey) String() string {
	if k == nil {
		return "AsymmetricKey(<nil>)"
	}
	return fmt.Sprintf("AsymmetricKey{alg=%s bits=%d sha256=%s}", k.Algorithm, k.info.KeyBits, k.PublicKeySHA256Hex()[:16])
}

// GoString returns String so %#v never prints secret key material.
func (k *AsymmetricKey) GoString() string { return k.String() }

// Clear zeroes all private material held by k (D-0064). Safe on nil and idempotent.
func (k *AsymmetricKey) Clear() {
	if k == nil {
		return
	}
	if k.rsaKey != nil {
		clearRSAPrivateKey(k.rsaKey)
		k.rsaKey = nil
	}
	if k.ecdsaKey != nil {
		clearECDSAPrivateKey(k.ecdsaKey)
		k.ecdsaKey = nil
	}
	clear(k.ed25519Key)
	k.ed25519Key = nil
	clear(k.ed448Key)
	k.ed448Key = nil
	k.x25519Key = nil
	clear(k.x448Priv)
	k.x448Priv = nil
	clearBigInt(k.brainpoolD)
	k.brainpoolD = nil
	clear(k.mldsaSeed)
	k.mldsaSeed = nil
	clear(k.mldsaExpanded)
	k.mldsaExpanded = nil
	k.mldsaKey = nil
	clear(k.slhdsaRaw)
	k.slhdsaRaw = nil
	k.slhdsaPriv = nil
	clear(k.mlkemSeed)
	k.mlkemSeed = nil
	clear(k.mlkemExpanded)
	k.mlkemExpanded = nil
	clear(k.xwingSeed)
	k.xwingSeed = nil
	clear(k.compMLDSASeed)
	k.compMLDSASeed = nil
	k.compMLDSAKey = nil
	if k.compTradKey != nil {
		k.compTradKey.Clear()
		k.compTradKey = nil
	}
}

func clearRSAPrivateKey(rk *rsa.PrivateKey) {
	if rk == nil {
		return
	}
	clearBigInt(rk.D)
	for _, p := range rk.Primes {
		clearBigInt(p)
	}
	clearBigInt(rk.Precomputed.Dp)
	clearBigInt(rk.Precomputed.Dq)
	clearBigInt(rk.Precomputed.Qinv)
	for i := range rk.Precomputed.CRTValues { //nolint:staticcheck // SA1019: zeroing deprecated CRTValues before discarding key (D-0064)
		clearBigInt(rk.Precomputed.CRTValues[i].Exp)   //nolint:staticcheck // SA1019: zeroing deprecated CRTValues before discarding key (D-0064)
		clearBigInt(rk.Precomputed.CRTValues[i].Coeff) //nolint:staticcheck // SA1019: zeroing deprecated CRTValues before discarding key (D-0064)
		clearBigInt(rk.Precomputed.CRTValues[i].R)     //nolint:staticcheck // SA1019: zeroing deprecated CRTValues before discarding key (D-0064)
	}
	clear(rk.Precomputed.CRTValues) //nolint:staticcheck // SA1019: zeroing deprecated CRTValues before discarding key (D-0064)
	rk.Precomputed.CRTValues = nil  //nolint:staticcheck // SA1019: zeroing deprecated CRTValues before discarding key (D-0064)
}

func clearECDSAPrivateKey(ek *ecdsa.PrivateKey) {
	if ek == nil {
		return
	}
	clearBigInt(ek.D) //nolint:staticcheck // SA1019: zeroing legacy D big.Int before discarding key (D-0064)
}

func clearBigInt(n *big.Int) {
	if n == nil {
		return
	}
	clear(n.Bits())
	n.SetInt64(0)
}

// PublicKeySHA256 computes the lowercase hex SHA-256 fingerprint of a DER-encoded SPKI.
func PublicKeySHA256(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return hex.EncodeToString(sum[:])
}

// PublicKeysMatch reports in constant time whether two DER-encoded SubjectPublicKeyInfo
// blobs represent the exact same public key. Works for all classical and PQC algorithms.
func PublicKeysMatch(certSPKIDER, keySPKIDER []byte) bool {
	if len(certSPKIDER) == 0 || len(certSPKIDER) != len(keySPKIDER) {
		return false
	}
	return subtle.ConstantTimeCompare(certSPKIDER, keySPKIDER) == 1
}

// ExtractCertSPKIDER extracts the raw DER SubjectPublicKeyInfo bytes directly from an
// X.509 certificate DER blob via ASN.1 parsing, supporting all classical and PQC algorithms
// (including SLH-DSA, Ed448 and Composite ML-DSA).
func ExtractCertSPKIDER(certDER []byte) ([]byte, error) {
	var cert struct {
		TBSCertificate struct {
			Version      int `asn1:"optional,explicit,default:0,tag:0"`
			SerialNumber asn1.RawValue
			Signature    pkix.AlgorithmIdentifier
			Issuer       asn1.RawValue
			Validity     asn1.RawValue
			Subject      asn1.RawValue
			PublicKey    asn1.RawValue
		}
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}
	rest, err := asn1.Unmarshal(certDER, &cert)
	if err != nil || len(rest) != 0 || len(cert.TBSCertificate.PublicKey.FullBytes) == 0 {
		return nil, errors.New("cert: malformed X.509 certificate DER")
	}
	return bytes.Clone(cert.TBSCertificate.PublicKey.FullBytes), nil
}

// MarshalPublicKeyPEM encodes key's SubjectPublicKeyInfo as a "PUBLIC KEY" PEM block.
func MarshalPublicKeyPEM(key *AsymmetricKey) ([]byte, error) {
	if key == nil || len(key.spkiDER) == 0 {
		return nil, ErrInvalidKey
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: key.spkiDER,
	}), nil
}

// --- GenerateAsymmetricKey ---

// GenerateAsymmetricKey generates a fresh key pair for any supported classical or PQC algorithm.
func GenerateAsymmetricKey(alg AsymmetricAlgorithm, opts GenerateKeyOptions) (*AsymmetricKey, error) {
	canon, err := NormalizeAlgorithmName(string(alg))
	if err != nil {
		return nil, err
	}
	info := algorithmByName[canon]

	switch info.Family {
	case "ml-dsa":
		return generateMLDSAKey(canon)
	case "slh-dsa":
		return generateSLHDSAKey(canon)
	case "composite-ml-dsa":
		return generateCompositeKey(canon)
	case "ml-kem":
		return generateMLKEMKey(canon)
	case "xwing":
		return generateXWingKey()
	case "rsa":
		if canon == AlgRSA16384 && !opts.AllowRSA16384Generate {
			return nil, ErrRSA16384Disallowed
		}
		rk, err := rsa.GenerateKey(rand.Reader, info.KeyBits)
		if err != nil {
			return nil, fmt.Errorf("cert: generate %s: %w", canon, err)
		}
		return newAsymmetricRSA(rk)
	case "ecdsa":
		if bp, ok := brainpoolCurveByAlg(canon); ok {
			return generateBrainpoolKey(canon, bp)
		}
		curve := nistCurveByAlg(canon)
		ek, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("cert: generate %s: %w", canon, err)
		}
		return newAsymmetricECDSA(ek)
	case "eddsa":
		if canon == AlgEd25519 {
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			return newAsymmetricEd25519(priv)
		}
		_, priv, err := ed448.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return newAsymmetricEd448(priv)
	case "xdh":
		if canon == AlgX25519 {
			priv, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			return newAsymmetricX25519(priv)
		}
		var priv x448.Key
		if _, err := rand.Read(priv[:]); err != nil {
			return nil, err
		}
		defer clear(priv[:])
		return newAsymmetricX448(priv[:])
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

// --- Constructors & Family Implementations ---

func buildSPKIDER(oid asn1.ObjectIdentifier, pubBytes []byte) ([]byte, error) {
	return asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: pubBytes, BitLength: len(pubBytes) * 8},
	})
}

func buildPKCS8DER(oid asn1.ObjectIdentifier, privBytes []byte) ([]byte, error) {
	return asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{
		Version:    0,
		Algorithm:  pkix.AlgorithmIdentifier{Algorithm: oid},
		PrivateKey: privBytes,
	})
}

func newAsymmetricRSA(rk *rsa.PrivateKey) (*AsymmetricKey, error) {
	if rk == nil || rk.N == nil || len(rk.Primes) != 2 || rk.E < 3 || rk.E%2 == 0 {
		return nil, ErrInvalidKey
	}
	var alg AsymmetricAlgorithm
	switch rk.N.BitLen() {
	case 2048:
		alg = AlgRSA2048
	case 3072:
		alg = AlgRSA3072
	case 4096:
		alg = AlgRSA4096
	case 8192:
		alg = AlgRSA8192
	case 16384:
		alg = AlgRSA16384
	default:
		return nil, fmt.Errorf("%w: unsupported RSA key size %d bits", ErrUnsupportedAlgorithm, rk.N.BitLen())
	}
	if err := rk.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	rk.Precompute()
	spki, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm: alg,
		info:      algorithmByName[alg],
		spkiDER:   spki,
		rsaKey:    rk,
	}, nil
}

func nistCurveByAlg(alg AsymmetricAlgorithm) elliptic.Curve {
	switch alg {
	case AlgECDSAP224:
		return elliptic.P224()
	case AlgECDSAP256:
		return elliptic.P256()
	case AlgECDSAP384:
		return elliptic.P384()
	case AlgECDSAP521:
		return elliptic.P521()
	default:
		return nil
	}
}

func newAsymmetricECDSA(ek *ecdsa.PrivateKey) (*AsymmetricKey, error) {
	if ek == nil || ek.Curve == nil {
		return nil, ErrInvalidKey
	}
	raw, err := ek.Bytes()
	if err != nil {
		return nil, ErrInvalidKey
	}
	clear(raw)
	var alg AsymmetricAlgorithm
	switch ek.Curve {
	case elliptic.P224():
		alg = AlgECDSAP224
	case elliptic.P256():
		alg = AlgECDSAP256
	case elliptic.P384():
		alg = AlgECDSAP384
	case elliptic.P521():
		alg = AlgECDSAP521
	default:
		return nil, ErrUnsupportedAlgorithm
	}
	spki, err := x509.MarshalPKIXPublicKey(&ek.PublicKey)
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm: alg,
		info:      algorithmByName[alg],
		spkiDER:   spki,
		ecdsaKey:  ek,
	}, nil
}

func newAsymmetricEd25519(priv ed25519.PrivateKey) (*AsymmetricKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKey
	}
	seed := priv.Seed()
	defer clear(seed)
	rebuilt := ed25519.NewKeyFromSeed(seed)
	defer clear(rebuilt)
	if subtle.ConstantTimeCompare(priv, rebuilt) != 1 {
		return nil, ErrInvalidKey
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm:  AlgEd25519,
		info:       algorithmByName[AlgEd25519],
		spkiDER:    spki,
		ed25519Key: bytes.Clone(priv),
	}, nil
}

func newAsymmetricEd448(priv ed448.PrivateKey) (*AsymmetricKey, error) {
	if len(priv) != ed448.PrivateKeySize {
		return nil, ErrInvalidKey
	}
	seed := priv.Seed()
	defer clear(seed)
	rebuilt := ed448.NewKeyFromSeed(seed)
	defer clear(rebuilt)
	if subtle.ConstantTimeCompare(priv, rebuilt) != 1 {
		return nil, ErrInvalidKey
	}
	pub, ok := priv.Public().(ed448.PublicKey)
	if !ok {
		return nil, ErrInvalidKey
	}
	spki, err := buildSPKIDER(oidEd448, pub)
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm: AlgEd448,
		info:      algorithmByName[AlgEd448],
		spkiDER:   spki,
		ed448Key:  bytes.Clone(priv),
	}, nil
}

func newAsymmetricX25519(priv *ecdh.PrivateKey) (*AsymmetricKey, error) {
	if priv == nil || priv.Curve() != ecdh.X25519() {
		return nil, ErrInvalidKey
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm: AlgX25519,
		info:      algorithmByName[AlgX25519],
		spkiDER:   spki,
		x25519Key: priv,
	}, nil
}

func newAsymmetricX448(privBytes []byte) (*AsymmetricKey, error) {
	if len(privBytes) != x448.Size {
		return nil, ErrInvalidKey
	}
	var sk, pk x448.Key
	copy(sk[:], privBytes)
	defer clear(sk[:])
	x448.KeyGen(&pk, &sk)
	spki, err := buildSPKIDER(oidX448, pk[:])
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm: AlgX448,
		info:      algorithmByName[AlgX448],
		spkiDER:   spki,
		x448Priv:  bytes.Clone(privBytes),
		x448Pub:   bytes.Clone(pk[:]),
	}, nil
}

// --- ML-DSA (RFC 9881, Go 1.27 crypto/mldsa + circl expandedKey support) ---

func mldsaParamsByAlg(alg AsymmetricAlgorithm) (mldsa.Parameters, int, int, error) {
	switch alg {
	case AlgMLDSA44:
		return mldsa.MLDSA44(), mldsa.MLDSA44PublicKeySize, circlmldsa44.PrivateKeySize, nil
	case AlgMLDSA65:
		return mldsa.MLDSA65(), mldsa.MLDSA65PublicKeySize, circlmldsa65.PrivateKeySize, nil
	case AlgMLDSA87:
		return mldsa.MLDSA87(), mldsa.MLDSA87PublicKeySize, circlmldsa87.PrivateKeySize, nil
	default:
		return mldsa.Parameters{}, 0, 0, ErrUnsupportedAlgorithm
	}
}

func deriveMLDSAExpandedFromSeed(alg AsymmetricAlgorithm, seed []byte) (pubBytes, expanded []byte, err error) {
	if len(seed) != mldsa.PrivateKeySize {
		return nil, nil, ErrInvalidKey
	}
	var seedArr [32]byte
	copy(seedArr[:], seed)
	defer clear(seedArr[:])

	switch alg {
	case AlgMLDSA44:
		pk, sk := circlmldsa44.NewKeyFromSeed(&seedArr)
		pub, _ := pk.MarshalBinary()
		exp, _ := sk.MarshalBinary()
		return pub, exp, nil
	case AlgMLDSA65:
		pk, sk := circlmldsa65.NewKeyFromSeed(&seedArr)
		pub, _ := pk.MarshalBinary()
		exp, _ := sk.MarshalBinary()
		return pub, exp, nil
	case AlgMLDSA87:
		pk, sk := circlmldsa87.NewKeyFromSeed(&seedArr)
		pub, _ := pk.MarshalBinary()
		exp, _ := sk.MarshalBinary()
		return pub, exp, nil
	default:
		return nil, nil, ErrUnsupportedAlgorithm
	}
}

func generateMLDSAKey(alg AsymmetricAlgorithm) (*AsymmetricKey, error) {
	params, _, _, err := mldsaParamsByAlg(alg)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, err
	}
	seed := sk.Bytes()
	defer clear(seed)
	return newAsymmetricMLDSAFromSeed(alg, seed)
}

func newAsymmetricMLDSAFromSeed(alg AsymmetricAlgorithm, seed []byte) (*AsymmetricKey, error) {
	params, _, _, err := mldsaParamsByAlg(alg)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	_, expanded, err := deriveMLDSAExpandedFromSeed(alg, seed)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(sk.PublicKey())
	if err != nil {
		clear(expanded)
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm:     alg,
		info:          algorithmByName[alg],
		spkiDER:       spki,
		mldsaKey:      sk,
		mldsaSeed:     bytes.Clone(seed),
		mldsaExpanded: expanded,
		mldsaPubBytes: bytes.Clone(sk.PublicKey().Bytes()),
	}, nil
}

func newAsymmetricMLDSAFromExpanded(alg AsymmetricAlgorithm, expanded []byte) (*AsymmetricKey, error) {
	_, _, expSize, err := mldsaParamsByAlg(alg)
	if err != nil {
		return nil, err
	}
	if len(expanded) != expSize {
		return nil, ErrInvalidKey
	}
	var pubBytes []byte
	switch alg {
	case AlgMLDSA44:
		var sk circlmldsa44.PrivateKey
		if err := sk.UnmarshalBinary(expanded); err != nil {
			return nil, ErrInvalidKey
		}
		pk, ok := sk.Public().(*circlmldsa44.PublicKey)
		if !ok {
			return nil, ErrInvalidKey
		}
		pubBytes, _ = pk.MarshalBinary()
	case AlgMLDSA65:
		var sk circlmldsa65.PrivateKey
		if err := sk.UnmarshalBinary(expanded); err != nil {
			return nil, ErrInvalidKey
		}
		pk, ok := sk.Public().(*circlmldsa65.PublicKey)
		if !ok {
			return nil, ErrInvalidKey
		}
		pubBytes, _ = pk.MarshalBinary()
	case AlgMLDSA87:
		var sk circlmldsa87.PrivateKey
		if err := sk.UnmarshalBinary(expanded); err != nil {
			return nil, ErrInvalidKey
		}
		pk, ok := sk.Public().(*circlmldsa87.PublicKey)
		if !ok {
			return nil, ErrInvalidKey
		}
		pubBytes, _ = pk.MarshalBinary()
	}
	info := algorithmByName[alg]
	spki, err := buildSPKIDER(info.OID, pubBytes)
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm:     alg,
		info:          info,
		spkiDER:       spki,
		mldsaExpanded: bytes.Clone(expanded),
		mldsaPubBytes: pubBytes,
	}, nil
}

func signMLDSAExpanded(alg AsymmetricAlgorithm, expanded, msg, ctx []byte) ([]byte, error) {
	switch alg {
	case AlgMLDSA44:
		var sk circlmldsa44.PrivateKey
		if err := sk.UnmarshalBinary(expanded); err != nil {
			return nil, ErrInvalidKey
		}
		sig := make([]byte, circlmldsa44.SignatureSize)
		if err := circlmldsa44.SignTo(&sk, msg, ctx, true, sig); err != nil {
			return nil, err
		}
		return sig, nil
	case AlgMLDSA65:
		var sk circlmldsa65.PrivateKey
		if err := sk.UnmarshalBinary(expanded); err != nil {
			return nil, ErrInvalidKey
		}
		sig := make([]byte, circlmldsa65.SignatureSize)
		if err := circlmldsa65.SignTo(&sk, msg, ctx, true, sig); err != nil {
			return nil, err
		}
		return sig, nil
	case AlgMLDSA87:
		var sk circlmldsa87.PrivateKey
		if err := sk.UnmarshalBinary(expanded); err != nil {
			return nil, ErrInvalidKey
		}
		sig := make([]byte, circlmldsa87.SignatureSize)
		if err := circlmldsa87.SignTo(&sk, msg, ctx, true, sig); err != nil {
			return nil, err
		}
		return sig, nil
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

// --- SLH-DSA (RFC 9909, all 12 Pure variants via circl/sign/slhdsa) ---

var slhdsaIDByAlg = map[AsymmetricAlgorithm]slhdsa.ID{
	AlgSLHDSASHA2128s:  slhdsa.SHA2_128s,
	AlgSLHDSASHA2128f:  slhdsa.SHA2_128f,
	AlgSLHDSASHA2192s:  slhdsa.SHA2_192s,
	AlgSLHDSASHA2192f:  slhdsa.SHA2_192f,
	AlgSLHDSASHA2256s:  slhdsa.SHA2_256s,
	AlgSLHDSASHA2256f:  slhdsa.SHA2_256f,
	AlgSLHDSASHAKE128s: slhdsa.SHAKE_128s,
	AlgSLHDSASHAKE128f: slhdsa.SHAKE_128f,
	AlgSLHDSASHAKE192s: slhdsa.SHAKE_192s,
	AlgSLHDSASHAKE192f: slhdsa.SHAKE_192f,
	AlgSLHDSASHAKE256s: slhdsa.SHAKE_256s,
	AlgSLHDSASHAKE256f: slhdsa.SHAKE_256f,
}

func generateSLHDSAKey(alg AsymmetricAlgorithm) (*AsymmetricKey, error) {
	id, ok := slhdsaIDByAlg[alg]
	if !ok {
		return nil, ErrUnsupportedAlgorithm
	}
	_, priv, err := slhdsa.GenerateKey(rand.Reader, id)
	if err != nil {
		return nil, err
	}
	raw, err := priv.MarshalBinary()
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return newAsymmetricSLHDSA(alg, raw)
}

func newAsymmetricSLHDSA(alg AsymmetricAlgorithm, raw []byte) (*AsymmetricKey, error) {
	id, ok := slhdsaIDByAlg[alg]
	if !ok {
		return nil, ErrUnsupportedAlgorithm
	}
	priv := slhdsa.PrivateKey{ID: id}
	if err := priv.UnmarshalBinary(raw); err != nil {
		return nil, ErrInvalidKey
	}
	pub := priv.PublicKey()
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	info := algorithmByName[alg]
	spki, err := buildSPKIDER(info.OID, pubBytes)
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm:  alg,
		info:       info,
		spkiDER:    spki,
		slhdsaID:   id,
		slhdsaPriv: &priv,
		slhdsaRaw:  bytes.Clone(raw),
		slhdsaPub:  pubBytes,
	}, nil
}

// --- ML-KEM (RFC 9935, Go stdlib 768/1024 + circl 512/768/1024) & X-Wing ---

func mlkemSizes(alg AsymmetricAlgorithm) (pubSize, expandedSize int, err error) {
	switch alg {
	case AlgMLKEM512:
		return mlkem512.PublicKeySize, mlkem512.PrivateKeySize, nil
	case AlgMLKEM768:
		return mlkem768.PublicKeySize, mlkem768.PrivateKeySize, nil
	case AlgMLKEM1024:
		return mlkem1024.PublicKeySize, mlkem1024.PrivateKeySize, nil
	default:
		return 0, 0, ErrUnsupportedAlgorithm
	}
}

func deriveMLKEMExpandedFromSeed(alg AsymmetricAlgorithm, seed []byte) (pubBytes, expanded []byte, err error) {
	if len(seed) != mlkem.SeedSize {
		return nil, nil, ErrInvalidKey
	}
	switch alg {
	case AlgMLKEM512:
		pk, sk := mlkem512.NewKeyFromSeed(seed)
		pub, _ := pk.MarshalBinary()
		exp, _ := sk.MarshalBinary()
		return pub, exp, nil
	case AlgMLKEM768:
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, nil, ErrInvalidKey
		}
		_, sk := mlkem768.NewKeyFromSeed(seed)
		exp, _ := sk.MarshalBinary()
		return bytes.Clone(dk.EncapsulationKey().Bytes()), exp, nil
	case AlgMLKEM1024:
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, nil, ErrInvalidKey
		}
		_, sk := mlkem1024.NewKeyFromSeed(seed)
		exp, _ := sk.MarshalBinary()
		return bytes.Clone(dk.EncapsulationKey().Bytes()), exp, nil
	default:
		return nil, nil, ErrUnsupportedAlgorithm
	}
}

func generateMLKEMKey(alg AsymmetricAlgorithm) (*AsymmetricKey, error) {
	var seed []byte
	switch alg {
	case AlgMLKEM512:
		seed = make([]byte, mlkem.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
	case AlgMLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		seed = dk.Bytes()
	case AlgMLKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		seed = dk.Bytes()
	default:
		return nil, ErrUnsupportedAlgorithm
	}
	defer clear(seed)
	return newAsymmetricMLKEMFromSeed(alg, seed)
}

func newAsymmetricMLKEMFromSeed(alg AsymmetricAlgorithm, seed []byte) (*AsymmetricKey, error) {
	pub, expanded, err := deriveMLKEMExpandedFromSeed(alg, seed)
	if err != nil {
		return nil, err
	}
	info := algorithmByName[alg]
	spki, err := buildSPKIDER(info.OID, pub)
	if err != nil {
		clear(expanded)
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm:     alg,
		info:          info,
		spkiDER:       spki,
		mlkemSeed:     bytes.Clone(seed),
		mlkemExpanded: expanded,
		mlkemPub:      pub,
	}, nil
}

func newAsymmetricMLKEMFromExpanded(alg AsymmetricAlgorithm, expanded []byte) (*AsymmetricKey, error) {
	_, expSize, err := mlkemSizes(alg)
	if err != nil {
		return nil, err
	}
	if len(expanded) != expSize {
		return nil, ErrInvalidKey
	}
	var pub []byte
	switch alg {
	case AlgMLKEM512:
		var sk mlkem512.PrivateKey
		if err := sk.Unpack(expanded); err != nil {
			return nil, ErrInvalidKey
		}
		pub, _ = sk.Public().MarshalBinary()
	case AlgMLKEM768:
		var sk mlkem768.PrivateKey
		if err := sk.Unpack(expanded); err != nil {
			return nil, ErrInvalidKey
		}
		pub, _ = sk.Public().MarshalBinary()
	case AlgMLKEM1024:
		var sk mlkem1024.PrivateKey
		if err := sk.Unpack(expanded); err != nil {
			return nil, ErrInvalidKey
		}
		pub, _ = sk.Public().MarshalBinary()
	}
	info := algorithmByName[alg]
	spki, err := buildSPKIDER(info.OID, pub)
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm:     alg,
		info:          info,
		spkiDER:       spki,
		mlkemExpanded: bytes.Clone(expanded),
		mlkemPub:      pub,
	}, nil
}

func generateXWingKey() (*AsymmetricKey, error) {
	seed := make([]byte, xwing.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	defer clear(seed)
	return newAsymmetricXWing(seed)
}

func newAsymmetricXWing(seed []byte) (*AsymmetricKey, error) {
	if len(seed) != xwing.SeedSize {
		return nil, ErrInvalidKey
	}
	_, pub := xwing.DeriveKeyPair(seed)
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	info := algorithmByName[AlgXWing]
	spki, err := buildSPKIDER(info.OID, pubBytes)
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm: AlgXWing,
		info:      info,
		spkiDER:   spki,
		xwingSeed: bytes.Clone(seed),
		xwingPub:  pubBytes,
	}, nil
}

// --- RFC 5639 Brainpool Short Weierstrass Prime-Field Curves ---

type weierstrassCurve struct {
	name    string
	alg     AsymmetricAlgorithm
	oid     asn1.ObjectIdentifier
	bitSize int
	byteLen int
	p, a, b *big.Int
	b3      *big.Int // 3*b mod p for complete projective formulas
	gx, gy  *big.Int
	n       *big.Int
}

func newWeierstrassCurve(name string, alg AsymmetricAlgorithm, oid asn1.ObjectIdentifier, bitSize, byteLen int, pHex, aHex, bHex, gxHex, gyHex, nHex string) *weierstrassCurve {
	p := mustHexBig(pHex)
	b := mustHexBig(bHex)
	b3 := new(big.Int).Mul(b, big.NewInt(3))
	b3.Mod(b3, p)
	return &weierstrassCurve{
		name:    name,
		alg:     alg,
		oid:     oid,
		bitSize: bitSize,
		byteLen: byteLen,
		p:       p,
		a:       mustHexBig(aHex),
		b:       b,
		b3:      b3,
		gx:      mustHexBig(gxHex),
		gy:      mustHexBig(gyHex),
		n:       mustHexBig(nHex),
	}
}

func mustHexBig(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("cert: invalid hex curve parameter")
	}
	return n
}

var (
	curveBrainpoolP256r1 = newWeierstrassCurve(
		"brainpoolP256r1",
		AlgBrainpoolP256r1,
		oidBrainpoolP256r1,
		256,
		32,
		"A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377",
		"7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9",
		"26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6",
		"8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262",
		"547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997",
		"A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7",
	)
	curveBrainpoolP384r1 = newWeierstrassCurve(
		"brainpoolP384r1",
		AlgBrainpoolP384r1,
		oidBrainpoolP384r1,
		384,
		48,
		"8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53",
		"7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826",
		"04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11",
		"1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E",
		"8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315",
		"8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565",
	)
	curveBrainpoolP512r1 = newWeierstrassCurve(
		"brainpoolP512r1",
		AlgBrainpoolP512r1,
		oidBrainpoolP512r1,
		512,
		64,
		"AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3",
		"7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA",
		"3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723",
		"81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822",
		"7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892",
		"AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069",
	)
)

func brainpoolCurveByAlg(alg AsymmetricAlgorithm) (*weierstrassCurve, bool) {
	switch alg {
	case AlgBrainpoolP256r1:
		return curveBrainpoolP256r1, true
	case AlgBrainpoolP384r1:
		return curveBrainpoolP384r1, true
	case AlgBrainpoolP512r1:
		return curveBrainpoolP512r1, true
	default:
		return nil, false
	}
}

func brainpoolCurveByOID(oid asn1.ObjectIdentifier) (*weierstrassCurve, bool) {
	switch {
	case oid.Equal(oidBrainpoolP256r1):
		return curveBrainpoolP256r1, true
	case oid.Equal(oidBrainpoolP384r1):
		return curveBrainpoolP384r1, true
	case oid.Equal(oidBrainpoolP512r1):
		return curveBrainpoolP512r1, true
	default:
		return nil, false
	}
}

func (c *weierstrassCurve) isOnCurve(x, y *big.Int) bool {
	if x == nil || y == nil || x.Sign() < 0 || y.Sign() < 0 || x.Cmp(c.p) >= 0 || y.Cmp(c.p) >= 0 {
		return false
	}
	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, c.p)
	x3 := new(big.Int).Mul(x, x)
	x3.Mod(x3, c.p)
	x3.Mul(x3, x)
	x3.Mod(x3, c.p)
	ax := new(big.Int).Mul(c.a, x)
	ax.Mod(ax, c.p)
	rhs := new(big.Int).Add(x3, ax)
	rhs.Add(rhs, c.b)
	rhs.Mod(rhs, c.p)
	return y2.Cmp(rhs) == 0
}

func (c *weierstrassCurve) double(x1, y1 *big.Int) (x3, y3 *big.Int) {
	if x1 == nil || y1 == nil || y1.Sign() == 0 {
		return nil, nil
	}
	// lambda = (3*x1^2 + a) / (2*y1) mod p
	num := new(big.Int).Mul(x1, x1)
	num.Mod(num, c.p)
	num.Mul(num, big.NewInt(3))
	num.Add(num, c.a)
	num.Mod(num, c.p)

	den := new(big.Int).Lsh(y1, 1)
	den.Mod(den, c.p)
	denInv := new(big.Int).ModInverse(den, c.p)
	if denInv == nil {
		return nil, nil
	}
	lam := new(big.Int).Mul(num, denInv)
	lam.Mod(lam, c.p)

	x3 = new(big.Int).Mul(lam, lam)
	x3.Sub(x3, x1)
	x3.Sub(x3, x1)
	x3.Mod(x3, c.p)

	y3 = new(big.Int).Sub(x1, x3)
	y3.Mul(y3, lam)
	y3.Sub(y3, y1)
	y3.Mod(y3, c.p)
	return x3, y3
}

func (c *weierstrassCurve) add(x1, y1, x2, y2 *big.Int) (x3, y3 *big.Int) {
	if x1 == nil || y1 == nil {
		return x2, y2
	}
	if x2 == nil || y2 == nil {
		return x1, y1
	}
	if x1.Cmp(x2) == 0 {
		if y1.Cmp(y2) == 0 {
			return c.double(x1, y1)
		}
		return nil, nil
	}
	num := new(big.Int).Sub(y2, y1)
	num.Mod(num, c.p)
	den := new(big.Int).Sub(x2, x1)
	den.Mod(den, c.p)
	denInv := new(big.Int).ModInverse(den, c.p)
	if denInv == nil {
		return nil, nil
	}
	lam := new(big.Int).Mul(num, denInv)
	lam.Mod(lam, c.p)

	x3 = new(big.Int).Mul(lam, lam)
	x3.Sub(x3, x1)
	x3.Sub(x3, x2)
	x3.Mod(x3, c.p)

	y3 = new(big.Int).Sub(x1, x3)
	y3.Mul(y3, lam)
	y3.Sub(y3, y1)
	y3.Mod(y3, c.p)
	return x3, y3
}

type projPoint struct {
	x, y, z *big.Int
}

// projAdd computes P1 + P2 using complete projective addition formulas (Renes-Costello-Batina
// 2016, Algorithm 1) valid for all points on short Weierstrass prime-order curves without
// branches on point at infinity, doubling, or additive inverses.
func (c *weierstrassCurve) projAdd(p1, p2 projPoint) projPoint {
	p := c.p
	addMod := func(u, v *big.Int) *big.Int {
		r := new(big.Int).Add(u, v)
		return r.Mod(r, p)
	}
	subMod := func(u, v *big.Int) *big.Int {
		r := new(big.Int).Sub(u, v)
		return r.Mod(r, p)
	}
	mulMod := func(u, v *big.Int) *big.Int {
		r := new(big.Int).Mul(u, v)
		return r.Mod(r, p)
	}

	t0 := mulMod(p1.x, p2.x)
	t1 := mulMod(p1.y, p2.y)
	t2 := mulMod(p1.z, p2.z)
	t3 := addMod(p1.x, p1.y)
	t4 := addMod(p2.x, p2.y)
	t3 = mulMod(t3, t4)
	t4 = addMod(t0, t1)
	t3 = subMod(t3, t4)
	t4 = addMod(p1.x, p1.z)
	t5 := addMod(p2.x, p2.z)
	t4 = mulMod(t4, t5)
	t5 = addMod(t0, t2)
	t4 = subMod(t4, t5)
	t5 = addMod(p1.y, p1.z)
	x3 := addMod(p2.y, p2.z)
	t5 = mulMod(t5, x3)
	x3 = addMod(t1, t2)
	t5 = subMod(t5, x3)
	z3 := mulMod(c.a, t4)
	x3 = mulMod(c.b3, t2)
	z3 = addMod(x3, z3)
	x3 = subMod(t1, z3)
	z3 = addMod(t1, z3)
	y3 := mulMod(x3, z3)
	t1 = addMod(t0, t0)
	t1 = addMod(t1, t0)
	t2 = mulMod(c.a, t2)
	t4 = mulMod(c.b3, t4)
	t1 = addMod(t1, t2)
	t2 = subMod(t0, t2)
	t2 = mulMod(c.a, t2)
	t4 = addMod(t4, t2)
	t0 = mulMod(t1, t4)
	y3 = addMod(y3, t0)
	t0 = mulMod(t5, t4)
	x3 = mulMod(t3, x3)
	x3 = subMod(x3, t0)
	t0 = mulMod(t3, t1)
	z3 = mulMod(t5, z3)
	z3 = addMod(z3, t0)
	return projPoint{x: x3, y: y3, z: z3}
}

// projDouble computes 2*P using complete projective doubling formulas (Renes-Costello-Batina
// 2016, Algorithm 3) valid for all points including infinity (0:1:0).
func (c *weierstrassCurve) projDouble(pt projPoint) projPoint {
	p := c.p
	addMod := func(u, v *big.Int) *big.Int {
		r := new(big.Int).Add(u, v)
		return r.Mod(r, p)
	}
	subMod := func(u, v *big.Int) *big.Int {
		r := new(big.Int).Sub(u, v)
		return r.Mod(r, p)
	}
	mulMod := func(u, v *big.Int) *big.Int {
		r := new(big.Int).Mul(u, v)
		return r.Mod(r, p)
	}

	t0 := mulMod(pt.x, pt.x)
	t1 := mulMod(pt.y, pt.y)
	t2 := mulMod(pt.z, pt.z)
	t3 := mulMod(pt.x, pt.y)
	t3 = addMod(t3, t3)
	z3 := mulMod(pt.x, pt.z)
	z3 = addMod(z3, z3)
	x3 := mulMod(c.a, z3)
	y3 := mulMod(c.b3, t2)
	y3 = addMod(x3, y3)
	x3 = subMod(t1, y3)
	y3 = addMod(t1, y3)
	y3 = mulMod(x3, y3)
	x3 = mulMod(t3, x3)
	z3 = mulMod(c.b3, z3)
	t2 = mulMod(c.a, t2)
	t3 = subMod(t0, t2)
	t3 = mulMod(c.a, t3)
	t3 = addMod(t3, z3)
	z3 = addMod(t0, t0)
	t0 = addMod(z3, t0)
	t0 = addMod(t0, t2)
	t0 = mulMod(t0, t3)
	y3 = addMod(y3, t0)
	t2 = mulMod(pt.y, pt.z)
	t2 = addMod(t2, t2)
	t0 = mulMod(t2, t3)
	x3 = subMod(x3, t0)
	z3 = mulMod(t2, t1)
	z3 = addMod(z3, z3)
	z3 = addMod(z3, z3)
	return projPoint{x: x3, y: y3, z: z3}
}

func (c *weierstrassCurve) projToAffine(pt projPoint) (*big.Int, *big.Int) {
	if pt.z == nil || pt.z.Sign() == 0 {
		return nil, nil
	}
	zInv := new(big.Int).ModInverse(pt.z, c.p)
	if zInv == nil {
		return nil, nil
	}
	x := new(big.Int).Mul(pt.x, zInv)
	x.Mod(x, c.p)
	y := new(big.Int).Mul(pt.y, zInv)
	y.Mod(y, c.p)
	return x, y
}

func cswapBigIntBuf(cond int, a, b *big.Int, ab, bb, tb []byte) {
	a.FillBytes(ab)
	b.FillBytes(bb)
	copy(tb, ab)
	subtle.ConstantTimeCopy(cond, ab, bb)
	subtle.ConstantTimeCopy(cond, bb, tb)
	a.SetBytes(ab)
	b.SetBytes(bb)
}

func (c *weierstrassCurve) scalarMult(bx, by, k *big.Int) (x, y *big.Int) {
	kMod := new(big.Int).Mod(k, c.n)
	defer clearBigInt(kMod)
	if kMod.Sign() == 0 {
		return nil, nil
	}
	kBytes := make([]byte, c.byteLen)
	kMod.FillBytes(kBytes)
	defer clear(kBytes)

	// Montgomery ladder with complete projective coordinates and fixed iteration over
	// c.n.BitLen(): executes identical add + double sequence for every scalar bit.
	r0 := projPoint{x: new(big.Int), y: big.NewInt(1), z: new(big.Int)}
	r1 := projPoint{x: new(big.Int).Set(bx), y: new(big.Int).Set(by), z: big.NewInt(1)}
	defer func() {
		clearBigInt(r0.x)
		clearBigInt(r0.y)
		clearBigInt(r0.z)
		clearBigInt(r1.x)
		clearBigInt(r1.y)
		clearBigInt(r1.z)
	}()

	ab := make([]byte, c.byteLen)
	bb := make([]byte, c.byteLen)
	tb := make([]byte, c.byteLen)
	defer func() {
		clear(ab)
		clear(bb)
		clear(tb)
	}()

	cswap := func(cond int, p, q *projPoint) {
		cswapBigIntBuf(cond, p.x, q.x, ab, bb, tb)
		cswapBigIntBuf(cond, p.y, q.y, ab, bb, tb)
		cswapBigIntBuf(cond, p.z, q.z, ab, bb, tb)
	}

	for i := c.n.BitLen() - 1; i >= 0; i-- {
		byteIdx := len(kBytes) - 1 - (i / 8)
		bit := int((kBytes[byteIdx] >> uint(i%8)) & 1)
		cswap(bit, &r0, &r1)
		sum := c.projAdd(r0, r1)
		dbl := c.projDouble(r0)
		r0, r1 = dbl, sum
		cswap(bit, &r0, &r1)
	}
	return c.projToAffine(r0)
}

func (c *weierstrassCurve) scalarBaseMult(k *big.Int) (x, y *big.Int) {
	return c.scalarMult(c.gx, c.gy, k)
}

func (c *weierstrassCurve) marshalUncompressed(x, y *big.Int) []byte {
	out := make([]byte, 1+2*c.byteLen)
	out[0] = 0x04
	x.FillBytes(out[1 : 1+c.byteLen])
	y.FillBytes(out[1+c.byteLen:])
	return out
}

func (c *weierstrassCurve) unmarshalUncompressed(data []byte) (*big.Int, *big.Int, error) {
	if len(data) != 1+2*c.byteLen || data[0] != 0x04 {
		return nil, nil, ErrInvalidKey
	}
	x := new(big.Int).SetBytes(data[1 : 1+c.byteLen])
	y := new(big.Int).SetBytes(data[1+c.byteLen:])
	if !c.isOnCurve(x, y) {
		return nil, nil, ErrInvalidKey
	}
	return x, y, nil
}

func (c *weierstrassCurve) hashToInt(digest []byte) *big.Int {
	orderBits := c.n.BitLen()
	orderBytes := (orderBits + 7) / 8
	if len(digest) > orderBytes {
		digest = digest[:orderBytes]
	}
	e := new(big.Int).SetBytes(digest)
	excess := len(digest)*8 - orderBits
	if excess > 0 {
		e.Rsh(e, uint(excess))
	}
	return e
}

func (c *weierstrassCurve) signASN1(d *big.Int, digest []byte) ([]byte, error) {
	e := c.hashToInt(digest)
	nMinus1 := new(big.Int).Sub(c.n, big.NewInt(1))
	for {
		k, err := rand.Int(rand.Reader, nMinus1)
		if err != nil {
			return nil, err
		}
		k.Add(k, big.NewInt(1))
		rx, _ := c.scalarBaseMult(k)
		if rx == nil {
			clearBigInt(k)
			continue
		}
		r := new(big.Int).Mod(rx, c.n)
		if r.Sign() == 0 {
			clearBigInt(k)
			continue
		}
		kInv := new(big.Int).ModInverse(k, c.n)
		if kInv == nil {
			clearBigInt(k)
			continue
		}
		s := new(big.Int).Mul(r, d)
		s.Add(s, e)
		s.Mul(s, kInv)
		s.Mod(s, c.n)
		clearBigInt(k)
		clearBigInt(kInv)
		if s.Sign() == 0 {
			continue
		}
		return asn1.Marshal(struct{ R, S *big.Int }{R: r, S: s})
	}
}

func (c *weierstrassCurve) verifyASN1(pubUncompressed, digest, sig []byte) bool {
	px, py, err := c.unmarshalUncompressed(pubUncompressed)
	if err != nil {
		return false
	}
	var rs struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(sig, &rs)
	if err != nil || len(rest) != 0 || rs.R == nil || rs.S == nil {
		return false
	}
	if rs.R.Sign() <= 0 || rs.R.Cmp(c.n) >= 0 || rs.S.Sign() <= 0 || rs.S.Cmp(c.n) >= 0 {
		return false
	}
	w := new(big.Int).ModInverse(rs.S, c.n)
	if w == nil {
		return false
	}
	e := c.hashToInt(digest)
	u1 := new(big.Int).Mul(e, w)
	u1.Mod(u1, c.n)
	u2 := new(big.Int).Mul(rs.R, w)
	u2.Mod(u2, c.n)
	x1, y1 := c.scalarBaseMult(u1)
	x2, y2 := c.scalarMult(px, py, u2)
	rx, _ := c.add(x1, y1, x2, y2)
	if rx == nil {
		return false
	}
	return new(big.Int).Mod(rx, c.n).Cmp(rs.R) == 0
}

func generateBrainpoolKey(alg AsymmetricAlgorithm, c *weierstrassCurve) (*AsymmetricKey, error) {
	nMinus1 := new(big.Int).Sub(c.n, big.NewInt(1))
	d, err := rand.Int(rand.Reader, nMinus1)
	if err != nil {
		return nil, err
	}
	defer clearBigInt(d)
	d.Add(d, big.NewInt(1))
	return newAsymmetricBrainpool(alg, c, d, nil)
}

func newAsymmetricBrainpool(alg AsymmetricAlgorithm, c *weierstrassCurve, d *big.Int, pub []byte) (*AsymmetricKey, error) {
	if d == nil || d.Sign() <= 0 || d.Cmp(c.n) >= 0 {
		return nil, ErrInvalidKey
	}
	px, py := c.scalarBaseMult(d)
	if px == nil || !c.isOnCurve(px, py) {
		return nil, ErrInvalidKey
	}
	derivedPub := c.marshalUncompressed(px, py)
	if len(pub) > 0 && !bytes.Equal(pub, derivedPub) {
		return nil, ErrInvalidKey
	}
	oidBytes, err := asn1.Marshal(c.oid)
	if err != nil {
		return nil, err
	}
	spki, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidECPublicKey,
			Parameters: asn1.RawValue{FullBytes: oidBytes},
		},
		PublicKey: asn1.BitString{Bytes: derivedPub, BitLength: len(derivedPub) * 8},
	})
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm:      alg,
		info:           algorithmByName[alg],
		spkiDER:        spki,
		brainpoolCurve: c,
		brainpoolD:     new(big.Int).Set(d),
		brainpoolPub:   derivedPub,
	}, nil
}

func marshalSEC1ECPrivateKeyNoPublicKey(curveOID asn1.ObjectIdentifier, privBytes []byte) ([]byte, error) {
	return asn1.Marshal(struct {
		Version       int
		PrivateKey    []byte
		NamedCurveOID asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	}{
		Version:       1,
		PrivateKey:    privBytes,
		NamedCurveOID: curveOID,
	})
}

func nistCurveOID(curve elliptic.Curve) (asn1.ObjectIdentifier, error) {
	switch curve {
	case elliptic.P256():
		return asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}, nil
	case elliptic.P384():
		return asn1.ObjectIdentifier{1, 3, 132, 0, 34}, nil
	case elliptic.P521():
		return asn1.ObjectIdentifier{1, 3, 132, 0, 35}, nil
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func marshalBrainpoolSEC1(c *weierstrassCurve, d *big.Int, pub []byte, includeOID, includePub bool) ([]byte, error) {
	privBytes := make([]byte, c.byteLen)
	d.FillBytes(privBytes)
	defer clear(privBytes)

	if includeOID && !includePub {
		return marshalSEC1ECPrivateKeyNoPublicKey(c.oid, privBytes)
	}
	if includeOID {
		return asn1.Marshal(struct {
			Version       int
			PrivateKey    []byte
			NamedCurveOID asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
			PublicKey     asn1.BitString        `asn1:"explicit,tag:1"`
		}{
			Version:       1,
			PrivateKey:    privBytes,
			NamedCurveOID: c.oid,
			PublicKey:     asn1.BitString{Bytes: pub, BitLength: len(pub) * 8},
		})
	}
	return asn1.Marshal(struct {
		Version    int
		PrivateKey []byte
		PublicKey  asn1.BitString `asn1:"explicit,tag:1"`
	}{
		Version:    1,
		PrivateKey: privBytes,
		PublicKey:  asn1.BitString{Bytes: pub, BitLength: len(pub) * 8},
	})
}

func marshalBrainpoolPKCS8(c *weierstrassCurve, d *big.Int, pub []byte) ([]byte, error) {
	sec1, err := marshalBrainpoolSEC1(c, d, pub, false, true)
	if err != nil {
		return nil, err
	}
	defer clear(sec1)
	oidBytes, err := asn1.Marshal(c.oid)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{
		Version: 0,
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidECPublicKey,
			Parameters: asn1.RawValue{FullBytes: oidBytes},
		},
		PrivateKey: sec1,
	})
}

// --- Composite ML-DSA (RFC 10073 — all 18 official combinations) ---

type compTradKind int

const (
	compTradRSAPSS compTradKind = iota
	compTradRSAPKCS15
	compTradECDSANIST
	compTradECDSABrainpool
	compTradEd25519
	compTradEd448
)

type compHashKind int

const (
	compHashSHA256 compHashKind = iota
	compHashSHA512
	compHashSHAKE256
)

type compositeSpec struct {
	alg          AsymmetricAlgorithm
	oid          asn1.ObjectIdentifier
	label        string
	mldsaAlg     AsymmetricAlgorithm
	mldsaPKSize  int
	mldsaSigSize int
	tradAlg      AsymmetricAlgorithm
	tradKind     compTradKind
	hashKind     compHashKind
	tradHash     crypto.Hash
	pssSaltLen   int
}

const compositeSignaturePrefix = "CompositeAlgorithmSignatures2025"

var compositeSpecs = []compositeSpec{
	{AlgCompositeMLDSA44RSA2048PSS, oidComp37, "COMPSIG-MLDSA44-RSA2048-PSS-SHA256", AlgMLDSA44, mldsa.MLDSA44PublicKeySize, mldsa.MLDSA44SignatureSize, AlgRSA2048, compTradRSAPSS, compHashSHA256, crypto.SHA256, 32},
	{AlgCompositeMLDSA44RSA2048PKCS15, oidComp38, "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", AlgMLDSA44, mldsa.MLDSA44PublicKeySize, mldsa.MLDSA44SignatureSize, AlgRSA2048, compTradRSAPKCS15, compHashSHA256, crypto.SHA256, 0},
	{AlgCompositeMLDSA44Ed25519, oidComp39, "COMPSIG-MLDSA44-Ed25519-SHA512", AlgMLDSA44, mldsa.MLDSA44PublicKeySize, mldsa.MLDSA44SignatureSize, AlgEd25519, compTradEd25519, compHashSHA512, 0, 0},
	{AlgCompositeMLDSA44ECDSAP256, oidComp40, "COMPSIG-MLDSA44-ECDSA-P256-SHA256", AlgMLDSA44, mldsa.MLDSA44PublicKeySize, mldsa.MLDSA44SignatureSize, AlgECDSAP256, compTradECDSANIST, compHashSHA256, crypto.SHA256, 0},
	{AlgCompositeMLDSA65RSA3072PSS, oidComp41, "COMPSIG-MLDSA65-RSA3072-PSS-SHA512", AlgMLDSA65, mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize, AlgRSA3072, compTradRSAPSS, compHashSHA512, crypto.SHA256, 32},
	{AlgCompositeMLDSA65RSA3072PKCS15, oidComp42, "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", AlgMLDSA65, mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize, AlgRSA3072, compTradRSAPKCS15, compHashSHA512, crypto.SHA256, 0},
	{AlgCompositeMLDSA65RSA4096PSS, oidComp43, "COMPSIG-MLDSA65-RSA4096-PSS-SHA512", AlgMLDSA65, mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize, AlgRSA4096, compTradRSAPSS, compHashSHA512, crypto.SHA384, 48},
	{AlgCompositeMLDSA65RSA4096PKCS15, oidComp44, "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", AlgMLDSA65, mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize, AlgRSA4096, compTradRSAPKCS15, compHashSHA512, crypto.SHA384, 0},
	{AlgCompositeMLDSA65ECDSAP256, oidComp45, "COMPSIG-MLDSA65-ECDSA-P256-SHA512", AlgMLDSA65, mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize, AlgECDSAP256, compTradECDSANIST, compHashSHA512, crypto.SHA256, 0},
	{AlgCompositeMLDSA65ECDSAP384, oidComp46, "COMPSIG-MLDSA65-ECDSA-P384-SHA512", AlgMLDSA65, mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize, AlgECDSAP384, compTradECDSANIST, compHashSHA512, crypto.SHA384, 0},
	{AlgCompositeMLDSA65ECDSABrainpoolP256r, oidComp47, "COMPSIG-MLDSA65-ECDSA-BP256-SHA512", AlgMLDSA65, mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize, AlgBrainpoolP256r1, compTradECDSABrainpool, compHashSHA512, crypto.SHA256, 0},
	{AlgCompositeMLDSA65Ed25519, oidComp48, "COMPSIG-MLDSA65-Ed25519-SHA512", AlgMLDSA65, mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize, AlgEd25519, compTradEd25519, compHashSHA512, 0, 0},
	{AlgCompositeMLDSA87ECDSAP384, oidComp49, "COMPSIG-MLDSA87-ECDSA-P384-SHA512", AlgMLDSA87, mldsa.MLDSA87PublicKeySize, mldsa.MLDSA87SignatureSize, AlgECDSAP384, compTradECDSANIST, compHashSHA512, crypto.SHA384, 0},
	{AlgCompositeMLDSA87ECDSABrainpoolP384r, oidComp50, "COMPSIG-MLDSA87-ECDSA-BP384-SHA512", AlgMLDSA87, mldsa.MLDSA87PublicKeySize, mldsa.MLDSA87SignatureSize, AlgBrainpoolP384r1, compTradECDSABrainpool, compHashSHA512, crypto.SHA384, 0},
	{AlgCompositeMLDSA87Ed448, oidComp51, "COMPSIG-MLDSA87-Ed448-SHAKE256", AlgMLDSA87, mldsa.MLDSA87PublicKeySize, mldsa.MLDSA87SignatureSize, AlgEd448, compTradEd448, compHashSHAKE256, 0, 0},
	{AlgCompositeMLDSA87RSA3072PSS, oidComp52, "COMPSIG-MLDSA87-RSA3072-PSS-SHA512", AlgMLDSA87, mldsa.MLDSA87PublicKeySize, mldsa.MLDSA87SignatureSize, AlgRSA3072, compTradRSAPSS, compHashSHA512, crypto.SHA256, 32},
	{AlgCompositeMLDSA87RSA4096PSS, oidComp53, "COMPSIG-MLDSA87-RSA4096-PSS-SHA512", AlgMLDSA87, mldsa.MLDSA87PublicKeySize, mldsa.MLDSA87SignatureSize, AlgRSA4096, compTradRSAPSS, compHashSHA512, crypto.SHA384, 48},
	{AlgCompositeMLDSA87ECDSAP521, oidComp54, "COMPSIG-MLDSA87-ECDSA-P521-SHA512", AlgMLDSA87, mldsa.MLDSA87PublicKeySize, mldsa.MLDSA87SignatureSize, AlgECDSAP521, compTradECDSANIST, compHashSHA512, crypto.SHA512, 0},
}

func compositeSpecByAlg(alg AsymmetricAlgorithm) (*compositeSpec, bool) {
	for i := range compositeSpecs {
		if compositeSpecs[i].alg == alg {
			return &compositeSpecs[i], true
		}
	}
	return nil, false
}

func compositeSpecByOID(oid asn1.ObjectIdentifier) (*compositeSpec, bool) {
	for i := range compositeSpecs {
		if compositeSpecs[i].oid.Equal(oid) {
			return &compositeSpecs[i], true
		}
	}
	return nil, false
}

func generateCompositeKey(alg AsymmetricAlgorithm) (*AsymmetricKey, error) {
	spec, ok := compositeSpecByAlg(alg)
	if !ok {
		return nil, ErrUnsupportedAlgorithm
	}
	params, _, _, err := mldsaParamsByAlg(spec.mldsaAlg)
	if err != nil {
		return nil, err
	}
	mlSK, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, err
	}
	tradKey, err := GenerateAsymmetricKey(spec.tradAlg, GenerateKeyOptions{})
	if err != nil {
		return nil, err
	}
	seed := mlSK.Bytes()
	defer clear(seed)
	k, err := newAsymmetricComposite(spec, seed, tradKey)
	if err != nil {
		tradKey.Clear()
		return nil, err
	}
	return k, nil
}

func compositeTradPublicBytes(spec *compositeSpec, trad *AsymmetricKey) ([]byte, error) {
	switch spec.tradKind {
	case compTradRSAPSS, compTradRSAPKCS15:
		return x509.MarshalPKCS1PublicKey(&trad.rsaKey.PublicKey), nil
	case compTradECDSANIST:
		return trad.ecdsaKey.PublicKey.Bytes()
	case compTradECDSABrainpool:
		return bytes.Clone(trad.brainpoolPub), nil
	case compTradEd25519:
		pub, ok := trad.ed25519Key.Public().(ed25519.PublicKey)
		if !ok {
			return nil, ErrInvalidKey
		}
		return bytes.Clone(pub), nil
	case compTradEd448:
		pub, ok := trad.ed448Key.Public().(ed448.PublicKey)
		if !ok {
			return nil, ErrInvalidKey
		}
		return bytes.Clone(pub), nil
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func compositeTradPrivateBytes(spec *compositeSpec, trad *AsymmetricKey) ([]byte, error) {
	switch spec.tradKind {
	case compTradRSAPSS, compTradRSAPKCS15:
		return x509.MarshalPKCS1PrivateKey(trad.rsaKey), nil
	case compTradECDSANIST:
		// RFC 10073 §4.2: ECPrivateKey in Composite ML-DSA MUST include parameters [0]
		// and omit publicKey [1].
		oid, err := nistCurveOID(trad.ecdsaKey.Curve)
		if err != nil {
			return nil, err
		}
		privBytes, err := trad.ecdsaKey.Bytes()
		if err != nil {
			return nil, err
		}
		defer clear(privBytes)
		return marshalSEC1ECPrivateKeyNoPublicKey(oid, privBytes)
	case compTradECDSABrainpool:
		// RFC 10073 §4.2: include parameters [0] and omit publicKey [1].
		return marshalBrainpoolSEC1(trad.brainpoolCurve, trad.brainpoolD, trad.brainpoolPub, true, false)
	case compTradEd25519:
		seed := trad.ed25519Key.Seed()
		defer clear(seed)
		return bytes.Clone(seed), nil
	case compTradEd448:
		seed := trad.ed448Key.Seed()
		defer clear(seed)
		return bytes.Clone(seed), nil
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func parseCompositeTradPrivateBytes(spec *compositeSpec, tradSK []byte) (*AsymmetricKey, error) {
	switch spec.tradKind {
	case compTradRSAPSS, compTradRSAPKCS15:
		rk, err := x509.ParsePKCS1PrivateKey(tradSK)
		if err != nil {
			return nil, ErrInvalidKey
		}
		k, err := newAsymmetricRSA(rk)
		if err != nil {
			clearRSAPrivateKey(rk)
			return nil, ErrInvalidKey
		}
		if k.Algorithm != spec.tradAlg {
			k.Clear()
			return nil, ErrInvalidKey
		}
		return k, nil
	case compTradECDSANIST:
		ek, err := x509.ParseECPrivateKey(tradSK)
		if err != nil {
			return nil, ErrInvalidKey
		}
		k, err := newAsymmetricECDSA(ek)
		if err != nil {
			clearECDSAPrivateKey(ek)
			return nil, ErrInvalidKey
		}
		if k.Algorithm != spec.tradAlg {
			k.Clear()
			return nil, ErrInvalidKey
		}
		return k, nil
	case compTradECDSABrainpool:
		k, err := parseSEC1ECPrivateKey(tradSK)
		if err != nil {
			return nil, ErrInvalidKey
		}
		if k.Algorithm != spec.tradAlg {
			k.Clear()
			return nil, ErrInvalidKey
		}
		return k, nil
	case compTradEd25519:
		if len(tradSK) != ed25519.SeedSize {
			return nil, ErrInvalidKey
		}
		priv := ed25519.NewKeyFromSeed(tradSK)
		defer clear(priv)
		return newAsymmetricEd25519(priv)
	case compTradEd448:
		if len(tradSK) != ed448.SeedSize {
			return nil, ErrInvalidKey
		}
		priv := ed448.NewKeyFromSeed(tradSK)
		defer clear(priv)
		return newAsymmetricEd448(priv)
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func newAsymmetricComposite(spec *compositeSpec, mldsaSeed []byte, tradKey *AsymmetricKey) (*AsymmetricKey, error) {
	if len(mldsaSeed) != mldsa.PrivateKeySize || tradKey == nil || tradKey.Algorithm != spec.tradAlg {
		return nil, ErrInvalidKey
	}
	params, _, _, err := mldsaParamsByAlg(spec.mldsaAlg)
	if err != nil {
		return nil, err
	}
	mlSK, err := mldsa.NewPrivateKey(params, mldsaSeed)
	if err != nil {
		return nil, ErrInvalidKey
	}
	tradPub, err := compositeTradPublicBytes(spec, tradKey)
	if err != nil {
		return nil, err
	}
	mlPub := mlSK.PublicKey().Bytes()
	compPub := make([]byte, 0, len(mlPub)+len(tradPub))
	compPub = append(compPub, mlPub...)
	compPub = append(compPub, tradPub...)
	spki, err := buildSPKIDER(spec.oid, compPub)
	if err != nil {
		return nil, err
	}
	return &AsymmetricKey{
		Algorithm:     spec.alg,
		info:          algorithmByName[spec.alg],
		spkiDER:       spki,
		compSpec:      spec,
		compMLDSASeed: bytes.Clone(mldsaSeed),
		compMLDSAKey:  mlSK,
		compTradKey:   tradKey,
	}, nil
}

func compositeMessageRepresentative(spec *compositeSpec, msg []byte) []byte {
	// RFC 10073 §5: M' = Prefix || Label || len(ctx) || ctx || PH(M)
	// with empty context (len(ctx) = 0x00).
	var ph []byte
	switch spec.hashKind {
	case compHashSHA256:
		sum := sha256.Sum256(msg)
		ph = sum[:]
	case compHashSHA512:
		sum := sha512.Sum512(msg)
		ph = sum[:]
	case compHashSHAKE256:
		ph = sha3.SumSHAKE256(msg, 64)
	}

	mPrime := make([]byte, 0, len(compositeSignaturePrefix)+len(spec.label)+1+len(ph))
	mPrime = append(mPrime, compositeSignaturePrefix...)
	mPrime = append(mPrime, spec.label...)
	mPrime = append(mPrime, 0x00) // empty context length
	mPrime = append(mPrime, ph...)
	return mPrime
}

func compositeTradDigest(spec *compositeSpec, mPrime []byte) (crypto.Hash, []byte) {
	switch spec.tradHash {
	case crypto.SHA256:
		sum := sha256.Sum256(mPrime)
		return crypto.SHA256, sum[:]
	case crypto.SHA384:
		sum := sha512.Sum384(mPrime)
		return crypto.SHA384, sum[:]
	case crypto.SHA512:
		sum := sha512.Sum512(mPrime)
		return crypto.SHA512, sum[:]
	default:
		panic("cert: composite spec missing traditional hash")
	}
}

func signComposite(k *AsymmetricKey, msg []byte) ([]byte, error) {
	spec := k.compSpec
	mPrime := compositeMessageRepresentative(spec, msg)

	mlSig, err := k.compMLDSAKey.Sign(rand.Reader, mPrime, &mldsa.Options{Context: spec.label})
	if err != nil {
		return nil, err
	}

	var tradSig []byte
	switch spec.tradKind {
	case compTradRSAPSS:
		h, digest := compositeTradDigest(spec, mPrime)
		tradSig, err = rsa.SignPSS(rand.Reader, k.compTradKey.rsaKey, h, digest, &rsa.PSSOptions{SaltLength: spec.pssSaltLen, Hash: h})
	case compTradRSAPKCS15:
		h, digest := compositeTradDigest(spec, mPrime)
		tradSig, err = rsa.SignPKCS1v15(rand.Reader, k.compTradKey.rsaKey, h, digest)
	case compTradECDSANIST:
		_, digest := compositeTradDigest(spec, mPrime)
		tradSig, err = ecdsa.SignASN1(rand.Reader, k.compTradKey.ecdsaKey, digest)
	case compTradECDSABrainpool:
		_, digest := compositeTradDigest(spec, mPrime)
		tradSig, err = k.compTradKey.brainpoolCurve.signASN1(k.compTradKey.brainpoolD, digest)
	case compTradEd25519:
		tradSig = ed25519.Sign(k.compTradKey.ed25519Key, mPrime)
	case compTradEd448:
		tradSig = ed448.Sign(k.compTradKey.ed448Key, mPrime, "")
	default:
		return nil, ErrUnsupportedAlgorithm
	}
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, len(mlSig)+len(tradSig))
	out = append(out, mlSig...)
	out = append(out, tradSig...)
	return out, nil
}

func verifyComposite(spec *compositeSpec, compPub, msg, sig []byte) error {
	if len(compPub) <= spec.mldsaPKSize || len(sig) <= spec.mldsaSigSize {
		return ErrInvalidCSR
	}
	mlSig := sig[:spec.mldsaSigSize]
	tradSig := sig[spec.mldsaSigSize:]

	mlPubBytes := compPub[:spec.mldsaPKSize]
	tradPubBytes := compPub[spec.mldsaPKSize:]

	mPrime := compositeMessageRepresentative(spec, msg)

	params, _, _, err := mldsaParamsByAlg(spec.mldsaAlg)
	if err != nil {
		return err
	}
	mlPK, err := mldsa.NewPublicKey(params, mlPubBytes)
	if err != nil {
		return ErrInvalidCSR
	}
	if err := mldsa.Verify(mlPK, mPrime, mlSig, &mldsa.Options{Context: spec.label}); err != nil {
		return fmt.Errorf("%w: composite ML-DSA verification failed", ErrInvalidCSR)
	}

	switch spec.tradKind {
	case compTradRSAPSS:
		rpk, err := x509.ParsePKCS1PublicKey(tradPubBytes)
		if err != nil {
			return ErrInvalidCSR
		}
		expectedBits := algorithmByName[spec.tradAlg].KeyBits
		if rpk.N == nil || rpk.N.BitLen() != expectedBits || rpk.E < 3 || rpk.E%2 == 0 {
			return fmt.Errorf("%w: composite RSA public key parameters do not match %s", ErrInvalidCSR, spec.tradAlg)
		}
		h, digest := compositeTradDigest(spec, mPrime)
		if err := rsa.VerifyPSS(rpk, h, digest, tradSig, &rsa.PSSOptions{SaltLength: spec.pssSaltLen, Hash: h}); err != nil {
			return fmt.Errorf("%w: composite RSA-PSS verification failed", ErrInvalidCSR)
		}
	case compTradRSAPKCS15:
		rpk, err := x509.ParsePKCS1PublicKey(tradPubBytes)
		if err != nil {
			return ErrInvalidCSR
		}
		expectedBits := algorithmByName[spec.tradAlg].KeyBits
		if rpk.N == nil || rpk.N.BitLen() != expectedBits || rpk.E < 3 || rpk.E%2 == 0 {
			return fmt.Errorf("%w: composite RSA public key parameters do not match %s", ErrInvalidCSR, spec.tradAlg)
		}
		h, digest := compositeTradDigest(spec, mPrime)
		if err := rsa.VerifyPKCS1v15(rpk, h, digest, tradSig); err != nil {
			return fmt.Errorf("%w: composite RSA-PKCS15 verification failed", ErrInvalidCSR)
		}
	case compTradECDSANIST:
		curve := nistCurveByAlg(spec.tradAlg)
		epk, err := ecdsa.ParseUncompressedPublicKey(curve, tradPubBytes)
		if err != nil {
			return ErrInvalidCSR
		}
		_, digest := compositeTradDigest(spec, mPrime)
		if !ecdsa.VerifyASN1(epk, digest, tradSig) {
			return fmt.Errorf("%w: composite ECDSA verification failed", ErrInvalidCSR)
		}
	case compTradECDSABrainpool:
		bp, _ := brainpoolCurveByAlg(spec.tradAlg)
		_, digest := compositeTradDigest(spec, mPrime)
		if !bp.verifyASN1(tradPubBytes, digest, tradSig) {
			return fmt.Errorf("%w: composite Brainpool ECDSA verification failed", ErrInvalidCSR)
		}
	case compTradEd25519:
		if len(tradPubBytes) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(tradPubBytes), mPrime, tradSig) {
			return fmt.Errorf("%w: composite Ed25519 verification failed", ErrInvalidCSR)
		}
	case compTradEd448:
		if len(tradPubBytes) != ed448.PublicKeySize || !ed448.Verify(ed448.PublicKey(tradPubBytes), mPrime, tradSig, "") {
			return fmt.Errorf("%w: composite Ed448 verification failed", ErrInvalidCSR)
		}
	default:
		return ErrUnsupportedAlgorithm
	}
	return nil
}

// --- Signing helper for non-stdlib and ML-DSA keys ---

// SignMessage signs msg using key (for signing algorithms).
func (k *AsymmetricKey) SignMessage(msg []byte) ([]byte, error) {
	if k == nil {
		return nil, ErrInvalidKey
	}
	if !k.info.CanSign {
		return nil, ErrCannotSign
	}
	switch k.info.Family {
	case "ml-dsa":
		if k.mldsaKey != nil {
			return k.mldsaKey.Sign(rand.Reader, msg, nil)
		}
		return signMLDSAExpanded(k.Algorithm, k.mldsaExpanded, msg, nil)
	case "slh-dsa":
		return slhdsa.SignRandomized(k.slhdsaPriv, rand.Reader, slhdsa.NewMessage(msg), nil)
	case "composite-ml-dsa":
		return signComposite(k, msg)
	case "eddsa":
		if k.Algorithm == AlgEd25519 {
			return ed25519.Sign(k.ed25519Key, msg), nil
		}
		return ed448.Sign(k.ed448Key, msg, ""), nil
	case "ecdsa":
		h := hashForECDSA(k.Algorithm)
		sum := h.New()
		sum.Write(msg)
		return ecdsa.SignASN1(rand.Reader, k.ecdsaKey, sum.Sum(nil))
	case "rsa":
		sum := sha256.Sum256(msg)
		return rsa.SignPKCS1v15(rand.Reader, k.rsaKey, crypto.SHA256, sum[:])
	default:
		return nil, ErrCannotSign
	}
}

func hashForECDSA(alg AsymmetricAlgorithm) crypto.Hash {
	switch alg {
	case AlgECDSAP224, AlgECDSAP256:
		return crypto.SHA256
	case AlgECDSAP384:
		return crypto.SHA384
	case AlgECDSAP521:
		return crypto.SHA512
	default:
		return crypto.SHA256
	}
}

// --- Export (MarshalPrivateKeyPEM) ---

// MarshalPrivateKeyPEM encodes key to PKCS#8 PEM ("PRIVATE KEY" by default, or PBES2
// "ENCRYPTED PRIVATE KEY" when opts.Encrypted or opts.Passphrase is set).
// For ML-DSA and ML-KEM, defaults to RFC 9881/9935 seed-only format (PQCFormatSeed).
// Temporary key material buffers are zeroed (D-0064).
func MarshalPrivateKeyPEM(key *AsymmetricKey, opts ExportKeyOptions) ([]byte, error) {
	if key == nil {
		return nil, ErrInvalidKey
	}
	der, err := marshalPrivateKeyPKCS8DER(key, opts.PQCFormat)
	if err != nil {
		return nil, err
	}
	defer clear(der)

	if opts.Encrypted || len(opts.Passphrase) > 0 {
		return dnssec.EncryptPKCS8PEM(der, opts.Passphrase)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

func encodePQCChoice(seed, expanded []byte, format PQCKeyFormat) ([]byte, error) {
	if format == "" {
		format = PQCFormatSeed
	}
	switch format {
	case PQCFormatSeed:
		if len(seed) == 0 {
			return nil, ErrPQCSeedMissing
		}
		// seed [0] IMPLICIT OCTET STRING
		return asn1.Marshal(asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: false,
			Bytes:      seed,
		})
	case PQCFormatExpanded:
		if len(expanded) == 0 {
			return nil, ErrInvalidKey
		}
		// expandedKey OCTET STRING
		return asn1.Marshal(expanded)
	case PQCFormatBoth:
		if len(seed) == 0 {
			return nil, ErrPQCSeedMissing
		}
		if len(expanded) == 0 {
			return nil, ErrInvalidKey
		}
		// both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
		return asn1.Marshal(struct {
			Seed        []byte
			ExpandedKey []byte
		}{
			Seed:        seed,
			ExpandedKey: expanded,
		})
	default:
		return nil, ErrInvalidPQCFormat
	}
}

func marshalPrivateKeyPKCS8DER(key *AsymmetricKey, pqcFmt PQCKeyFormat) ([]byte, error) {
	switch key.info.Family {
	case "rsa":
		return x509.MarshalPKCS8PrivateKey(key.rsaKey)
	case "ecdsa":
		if key.brainpoolCurve != nil {
			return marshalBrainpoolPKCS8(key.brainpoolCurve, key.brainpoolD, key.brainpoolPub)
		}
		return x509.MarshalPKCS8PrivateKey(key.ecdsaKey)
	case "eddsa":
		if key.Algorithm == AlgEd25519 {
			return x509.MarshalPKCS8PrivateKey(key.ed25519Key)
		}
		seed := key.ed448Key.Seed()
		defer clear(seed)
		inner, err := asn1.Marshal(seed)
		if err != nil {
			return nil, err
		}
		defer clear(inner)
		return buildPKCS8DER(oidEd448, inner)
	case "xdh":
		if key.Algorithm == AlgX25519 {
			return x509.MarshalPKCS8PrivateKey(key.x25519Key)
		}
		inner, err := asn1.Marshal(key.x448Priv)
		if err != nil {
			return nil, err
		}
		defer clear(inner)
		return buildPKCS8DER(oidX448, inner)
	case "ml-dsa":
		inner, err := encodePQCChoice(key.mldsaSeed, key.mldsaExpanded, pqcFmt)
		if err != nil {
			return nil, err
		}
		defer clear(inner)
		return buildPKCS8DER(key.info.OID, inner)
	case "slh-dsa":
		// RFC 9909: raw SK.seed || SK.prf || PK.seed || PK.root directly inside privateKey OCTET STRING.
		return buildPKCS8DER(key.info.OID, key.slhdsaRaw)
	case "ml-kem":
		inner, err := encodePQCChoice(key.mlkemSeed, key.mlkemExpanded, pqcFmt)
		if err != nil {
			return nil, err
		}
		defer clear(inner)
		return buildPKCS8DER(key.info.OID, inner)
	case "xwing":
		return buildPKCS8DER(oidXWing, key.xwingSeed)
	case "composite-ml-dsa":
		// RFC 10073 §4.2: raw concatenation mldsaSeed (32 B) || tradSK.
		tradSK, err := compositeTradPrivateBytes(key.compSpec, key.compTradKey)
		if err != nil {
			return nil, err
		}
		defer clear(tradSK)
		raw := make([]byte, 0, len(key.compMLDSASeed)+len(tradSK))
		raw = append(raw, key.compMLDSASeed...)
		raw = append(raw, tradSK...)
		defer clear(raw)
		return buildPKCS8DER(key.compSpec.oid, raw)
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

// --- Import (ParseAsymmetricPrivateKey) ---

// ParseAsymmetricPrivateKey parses a private key from PKCS#8 ("PRIVATE KEY"), PBES2 encrypted
// PKCS#8 ("ENCRYPTED PRIVATE KEY"), PKCS#1 ("RSA PRIVATE KEY"), SEC1 ("EC PRIVATE KEY"), or
// BIND 9 v1.3 ("Private-key-format: v1.3") format.
// For ML-DSA and ML-KEM, accepts all three ASN.1 CHOICE encodings (seed, expandedKey, both),
// verifying bit-for-bit that KeyGen(seed) == expandedKey when both are present.
func ParseAsymmetricPrivateKey(data, passphrase []byte) (*AsymmetricKey, error) {
	if len(data) == 0 || len(data) > 1<<20 {
		return nil, ErrInvalidKey
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, ErrInvalidKey
	}
	if !bytes.Contains(trimmed, []byte("-----BEGIN ")) {
		if isBINDPrivateKeyText(trimmed) {
			return parseBINDAsymmetricPrivateKey(trimmed)
		}
		return nil, ErrInvalidKey
	}

	block, rest := pem.Decode(trimmed)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalidKey
	}
	defer clear(block.Bytes)

	switch block.Type {
	case "ENCRYPTED PRIVATE KEY":
		plainDER, err := dnssec.DecryptPKCS8PEM(trimmed, passphrase)
		if err != nil {
			return nil, err
		}
		defer clear(plainDER)
		return parsePKCS8DER(plainDER)
	case "PRIVATE KEY":
		return parsePKCS8DER(block.Bytes)
	case "RSA PRIVATE KEY":
		rk, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, ErrInvalidKey
		}
		k, err := newAsymmetricRSA(rk)
		if err != nil {
			clearRSAPrivateKey(rk)
			return nil, err
		}
		return k, nil
	case "EC PRIVATE KEY":
		return parseSEC1ECPrivateKey(block.Bytes)
	default:
		return nil, ErrInvalidKey
	}
}

func isBINDPrivateKeyText(data []byte) bool {
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == ';' {
			continue
		}
		return bytes.HasPrefix(line, []byte("Private-key-format:"))
	}
	return false
}

func parseBINDAsymmetricPrivateKey(data []byte) (*AsymmetricKey, error) {
	pk, err := dnssec.ImportPrivateKey(data, dnssec.ImportKeyOptions{})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	defer pk.Clear()
	exp, err := dnssec.ExportPrivateKey(pk, dns.Name{}, dnssec.ExportPKCS8PEM, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	defer exp.Clear()
	return ParseAsymmetricPrivateKey(exp.PrivatePEM, nil)
}

func parseSEC1ECPrivateKey(der []byte) (*AsymmetricKey, error) {
	if ek, err := x509.ParseECPrivateKey(der); err == nil {
		k, err := newAsymmetricECDSA(ek)
		if err != nil {
			clearECDSAPrivateKey(ek)
			return nil, err
		}
		return k, nil
	}
	// Try RFC 5639 Brainpool SEC1 ECPrivateKey.
	var sec1 struct {
		Version       int
		PrivateKey    []byte
		NamedCurveOID asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
		PublicKey     asn1.BitString        `asn1:"optional,explicit,tag:1"`
	}
	rest, err := asn1.Unmarshal(der, &sec1)
	if err != nil || len(rest) != 0 || sec1.Version != 1 || len(sec1.PrivateKey) == 0 {
		return nil, ErrInvalidKey
	}
	defer clear(sec1.PrivateKey)
	bp, ok := brainpoolCurveByOID(sec1.NamedCurveOID)
	if !ok {
		return nil, ErrUnsupportedAlgorithm
	}
	d := new(big.Int).SetBytes(sec1.PrivateKey)
	defer clearBigInt(d)
	return newAsymmetricBrainpool(bp.alg, bp, d, sec1.PublicKey.Bytes)
}

func parsePKCS8DER(der []byte) (*AsymmetricKey, error) {
	var rawSeq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &rawSeq)
	if err != nil || len(rest) != 0 || rawSeq.Class != asn1.ClassUniversal || rawSeq.Tag != asn1.TagSequence {
		return nil, ErrInvalidKey
	}
	var version int
	body, err := asn1.Unmarshal(rawSeq.Bytes, &version)
	if err != nil || (version != 0 && version != 1) {
		return nil, ErrInvalidKey
	}
	var algo pkix.AlgorithmIdentifier
	body, err = asn1.Unmarshal(body, &algo)
	if err != nil {
		return nil, ErrInvalidKey
	}
	var privBytes []byte
	body, err = asn1.Unmarshal(body, &privBytes)
	if err != nil {
		return nil, ErrInvalidKey
	}
	defer clear(privBytes)

	// RFC 5958 OneAsymmetricKey optional trailing fields:
	//   attributes [0] IMPLICIT Attributes OPTIONAL
	//   publicKey  [1] IMPLICIT PublicKey OPTIONAL (only allowed when version == 1)
	var v2PubKey []byte
	if len(body) > 0 {
		var opt asn1.RawValue
		body, err = asn1.Unmarshal(body, &opt)
		if err != nil {
			return nil, ErrInvalidKey
		}
		switch {
		case opt.Class == asn1.ClassContextSpecific && opt.Tag == 0 && opt.IsCompound:
			// Optional attributes [0]; if more follows, must be publicKey [1] in v1.
			if len(body) > 0 {
				if version != 1 {
					return nil, ErrInvalidKey
				}
				body, err = asn1.Unmarshal(body, &opt)
				if err != nil {
					return nil, ErrInvalidKey
				}
				if opt.Class != asn1.ClassContextSpecific || opt.Tag != 1 || opt.IsCompound || len(opt.Bytes) < 1 || opt.Bytes[0] != 0 {
					return nil, ErrInvalidKey
				}
				v2PubKey = opt.Bytes[1:]
			}
		case version == 1 && opt.Class == asn1.ClassContextSpecific && opt.Tag == 1 && !opt.IsCompound:
			if len(opt.Bytes) < 1 || opt.Bytes[0] != 0 {
				return nil, ErrInvalidKey
			}
			v2PubKey = opt.Bytes[1:]
		default:
			return nil, ErrInvalidKey
		}
		if len(body) != 0 {
			return nil, ErrInvalidKey
		}
	}

	k, err := parsePKCS8KeyMaterial(der, algo, privBytes)
	if err != nil {
		return nil, err
	}
	if len(v2PubKey) > 0 {
		var spki struct {
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}
		if r, err := asn1.Unmarshal(k.spkiDER, &spki); err != nil || len(r) != 0 || spki.PublicKey.BitLength%8 != 0 || subtle.ConstantTimeCompare(v2PubKey, spki.PublicKey.Bytes) != 1 {
			k.Clear()
			return nil, ErrInvalidKey
		}
	}
	return k, nil
}

func parsePKCS8KeyMaterial(der []byte, algo pkix.AlgorithmIdentifier, privBytes []byte) (*AsymmetricKey, error) {
	oid := algo.Algorithm

	// 1. ML-DSA (RFC 9881) — supports seed, expandedKey, and both (strict bit-for-bit check).
	switch {
	case oid.Equal(oidMLDSA44):
		return parseMLDSAPrivateKey(AlgMLDSA44, algo, privBytes)
	case oid.Equal(oidMLDSA65):
		return parseMLDSAPrivateKey(AlgMLDSA65, algo, privBytes)
	case oid.Equal(oidMLDSA87):
		return parseMLDSAPrivateKey(AlgMLDSA87, algo, privBytes)
	}

	// 2. SLH-DSA (RFC 9909) — all 12 Pure OIDs.
	for _, info := range algorithmCatalog {
		if info.Family == "slh-dsa" && oid.Equal(info.OID) {
			if len(algo.Parameters.FullBytes) != 0 {
				return nil, ErrInvalidKey
			}
			return newAsymmetricSLHDSA(info.Algorithm, privBytes)
		}
	}

	// 3. Composite ML-DSA (RFC 10073) — all 18 OIDs.
	if spec, ok := compositeSpecByOID(oid); ok {
		if len(algo.Parameters.FullBytes) != 0 || len(privBytes) <= mldsa.PrivateKeySize {
			return nil, ErrInvalidKey
		}
		mldsaSeed := privBytes[:mldsa.PrivateKeySize]
		tradSK := privBytes[mldsa.PrivateKeySize:]
		tradKey, err := parseCompositeTradPrivateBytes(spec, tradSK)
		if err != nil {
			return nil, err
		}
		k, err := newAsymmetricComposite(spec, mldsaSeed, tradKey)
		if err != nil {
			tradKey.Clear()
			return nil, err
		}
		return k, nil
	}

	// 4. ML-KEM (RFC 9935) — 512, 768, 1024.
	switch {
	case oid.Equal(oidMLKEM512):
		return parseMLKEMPrivateKey(AlgMLKEM512, algo, privBytes)
	case oid.Equal(oidMLKEM768):
		return parseMLKEMPrivateKey(AlgMLKEM768, algo, privBytes)
	case oid.Equal(oidMLKEM1024):
		return parseMLKEMPrivateKey(AlgMLKEM1024, algo, privBytes)
	case oid.Equal(oidXWing):
		if len(algo.Parameters.FullBytes) != 0 {
			return nil, ErrInvalidKey
		}
		return newAsymmetricXWing(privBytes)
	}

	// 5. Ed448 & X448 (RFC 8410).
	if oid.Equal(oidEd448) {
		if len(algo.Parameters.FullBytes) != 0 {
			return nil, ErrInvalidKey
		}
		var seed []byte
		r, err := asn1.Unmarshal(privBytes, &seed)
		if err != nil || len(r) != 0 || len(seed) != ed448.SeedSize {
			return nil, ErrInvalidKey
		}
		defer clear(seed)
		priv := ed448.NewKeyFromSeed(seed)
		defer clear(priv)
		return newAsymmetricEd448(priv)
	}
	if oid.Equal(oidX448) {
		if len(algo.Parameters.FullBytes) != 0 {
			return nil, ErrInvalidKey
		}
		var raw []byte
		r, err := asn1.Unmarshal(privBytes, &raw)
		if err != nil || len(r) != 0 || len(raw) != x448.Size {
			return nil, ErrInvalidKey
		}
		defer clear(raw)
		return newAsymmetricX448(raw)
	}

	// 6. Brainpool ECDSA (RFC 5639).
	if oid.Equal(oidECPublicKey) {
		var curveOID asn1.ObjectIdentifier
		if r, err := asn1.Unmarshal(algo.Parameters.FullBytes, &curveOID); err == nil && len(r) == 0 {
			if bp, ok := brainpoolCurveByOID(curveOID); ok {
				var sec1 struct {
					Version       int
					PrivateKey    []byte
					NamedCurveOID asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
					PublicKey     asn1.BitString        `asn1:"optional,explicit,tag:1"`
				}
				if r2, err := asn1.Unmarshal(privBytes, &sec1); err != nil || len(r2) != 0 || sec1.Version != 1 || len(sec1.PrivateKey) == 0 {
					return nil, ErrInvalidKey
				}
				defer clear(sec1.PrivateKey)
				if len(sec1.NamedCurveOID) > 0 && !sec1.NamedCurveOID.Equal(curveOID) {
					return nil, ErrInvalidKey
				}
				d := new(big.Int).SetBytes(sec1.PrivateKey)
				defer clearBigInt(d)
				return newAsymmetricBrainpool(bp.alg, bp, d, sec1.PublicKey.Bytes)
			}
		}
	}

	// 7. Standard library PKCS#8 (RSA, NIST ECDSA, Ed25519, X25519).
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	switch k := parsed.(type) {
	case *rsa.PrivateKey:
		res, err := newAsymmetricRSA(k)
		if err != nil {
			clearRSAPrivateKey(k)
			return nil, err
		}
		return res, nil
	case *ecdsa.PrivateKey:
		res, err := newAsymmetricECDSA(k)
		if err != nil {
			clearECDSAPrivateKey(k)
			return nil, err
		}
		return res, nil
	case ed25519.PrivateKey:
		defer clear(k)
		return newAsymmetricEd25519(k)
	case *ecdh.PrivateKey:
		return newAsymmetricX25519(k)
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func decodePQCChoice(inner []byte, seedSize, expandedSize int) (seed, expanded []byte, err error) {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(inner, &raw)
	if err != nil || len(rest) != 0 {
		return nil, nil, ErrInvalidKey
	}
	switch {
	case raw.Class == asn1.ClassContextSpecific && raw.Tag == 0 && !raw.IsCompound:
		// seed [0] IMPLICIT OCTET STRING
		if len(raw.Bytes) != seedSize {
			return nil, nil, ErrInvalidKey
		}
		return bytes.Clone(raw.Bytes), nil, nil
	case raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagOctetString && !raw.IsCompound:
		// expandedKey OCTET STRING
		if len(raw.Bytes) != expandedSize {
			return nil, nil, ErrInvalidKey
		}
		return nil, bytes.Clone(raw.Bytes), nil
	case raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagSequence && raw.IsCompound:
		// both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
		var both struct {
			Seed        []byte
			ExpandedKey []byte
		}
		r, err := asn1.Unmarshal(inner, &both)
		if err != nil || len(r) != 0 || len(both.Seed) != seedSize || len(both.ExpandedKey) != expandedSize {
			clear(both.Seed)
			clear(both.ExpandedKey)
			return nil, nil, ErrInvalidKey
		}
		return both.Seed, both.ExpandedKey, nil
	default:
		return nil, nil, ErrInvalidKey
	}
}

func parseMLDSAPrivateKey(alg AsymmetricAlgorithm, algo pkix.AlgorithmIdentifier, privBytes []byte) (*AsymmetricKey, error) {
	if len(algo.Parameters.FullBytes) != 0 {
		return nil, ErrInvalidKey
	}
	_, _, expSize, err := mldsaParamsByAlg(alg)
	if err != nil {
		return nil, err
	}
	seed, expanded, err := decodePQCChoice(privBytes, mldsa.PrivateKeySize, expSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	defer clear(expanded)

	switch {
	case len(seed) > 0 && len(expanded) > 0:
		_, derived, err := deriveMLDSAExpandedFromSeed(alg, seed)
		if err != nil {
			return nil, err
		}
		defer clear(derived)
		if subtle.ConstantTimeCompare(derived, expanded) != 1 {
			return nil, ErrPQCSeedExpandedDiverg
		}
		return newAsymmetricMLDSAFromSeed(alg, seed)
	case len(seed) > 0:
		return newAsymmetricMLDSAFromSeed(alg, seed)
	default:
		return newAsymmetricMLDSAFromExpanded(alg, expanded)
	}
}

func parseMLKEMPrivateKey(alg AsymmetricAlgorithm, algo pkix.AlgorithmIdentifier, privBytes []byte) (*AsymmetricKey, error) {
	if len(algo.Parameters.FullBytes) != 0 {
		return nil, ErrInvalidKey
	}
	_, expSize, err := mlkemSizes(alg)
	if err != nil {
		return nil, err
	}
	seed, expanded, err := decodePQCChoice(privBytes, mlkem.SeedSize, expSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	defer clear(expanded)

	switch {
	case len(seed) > 0 && len(expanded) > 0:
		_, derived, err := deriveMLKEMExpandedFromSeed(alg, seed)
		if err != nil {
			return nil, err
		}
		defer clear(derived)
		if subtle.ConstantTimeCompare(derived, expanded) != 1 {
			return nil, ErrPQCSeedExpandedDiverg
		}
		return newAsymmetricMLKEMFromSeed(alg, seed)
	case len(seed) > 0:
		return newAsymmetricMLKEMFromSeed(alg, seed)
	default:
		return newAsymmetricMLKEMFromExpanded(alg, expanded)
	}
}
