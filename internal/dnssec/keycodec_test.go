package dnssec

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 used only in tests to construct OpenSSL-compatible PBKDF2-HMAC-SHA1 vectors
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	stdhash "hash"
	"math/big"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
)

// makePBES2CBCPEM builds a valid RFC 8018 PBES2 AES-CBC encrypted PKCS#8 PEM block
// matching OpenSSL output for testing interoperability across ciphers, PRFs, and parameters.
func makePBES2CBCPEM(
	t *testing.T,
	pkcs8DER []byte,
	passphrase []byte,
	cipherOID asn1.ObjectIdentifier,
	prfOID asn1.ObjectIdentifier,
	omitPRF bool,
	explicitKeyLen int,
	iterations int,
	corruptPad bool,
) []byte {
	t.Helper()
	keyLen := 32
	if cipherOID.Equal(oidAES128CBC) {
		keyLen = 16
	}
	var prf func() stdhash.Hash
	switch {
	case prfOID.Equal(oidHMACWithSHA256):
		prf = sha256.New
	case prfOID.Equal(oidHMACWithSHA512):
		prf = sha512.New
	default:
		prf = sha1.New
	}

	salt := make([]byte, 16)
	_, err := rand.Read(salt)
	must(t, err)
	iv := make([]byte, aes.BlockSize)
	_, err = rand.Read(iv)
	must(t, err)

	dk, err := pbkdf2.Key(prf, string(passphrase), salt, iterations, keyLen)
	must(t, err)
	defer clear(dk)

	block, err := aes.NewCipher(dk)
	must(t, err)

	padLen := aes.BlockSize - (len(pkcs8DER) % aes.BlockSize)
	padded := make([]byte, len(pkcs8DER)+padLen)
	copy(padded, pkcs8DER)
	for i := len(pkcs8DER); i < len(padded); i++ {
		padded[i] = byte(padLen & 0xff)
	}
	if corruptPad {
		padded[len(padded)-1] ^= 0xff
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	clear(padded)

	type pbkdf2Build struct {
		Salt           []byte
		IterationCount int
		KeyLength      int                      `asn1:"optional"`
		PRF            pkix.AlgorithmIdentifier `asn1:"optional"`
	}
	kb := pbkdf2Build{
		Salt:           salt,
		IterationCount: iterations,
		KeyLength:      explicitKeyLen,
	}
	if !omitPRF {
		kb.PRF = pkix.AlgorithmIdentifier{
			Algorithm:  prfOID,
			Parameters: asn1.NullRawValue,
		}
	}
	kdfBytes, err := asn1.Marshal(kb)
	must(t, err)
	ivBytes, err := asn1.Marshal(iv)
	must(t, err)
	pbes2Bytes, err := asn1.Marshal(pbes2Params{
		KDF: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBKDF2,
			Parameters: asn1.RawValue{FullBytes: kdfBytes},
		},
		EncScheme: pkix.AlgorithmIdentifier{
			Algorithm:  cipherOID,
			Parameters: asn1.RawValue{FullBytes: ivBytes},
		},
	})
	must(t, err)
	encInfoBytes, err := asn1.Marshal(encryptedPrivateKeyInfo{
		Algo: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBES2,
			Parameters: asn1.RawValue{FullBytes: pbes2Bytes},
		},
		EncryptedData: ciphertext,
	})
	must(t, err)

	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeEncryptedPrivateKey,
		Bytes: encInfoBytes,
	})
}

func TestExportImportRoundTripAllAlgorithmsAndFormats(t *testing.T) {
	origin := mustName(t, "Example.COM")
	lowerOrigin := origin.Lower()
	zoneLines := soaLine + "@ NS ns1.example.com.\nns1 A 192.0.2.1\nwww A 192.0.2.2\n"
	passphrase := []byte("correct-horse-battery-staple")

	cases := []struct {
		name string
		alg  uint8
		bits int
	}{
		{"RSASHA256-2048", AlgRSASHA256, 2048},
		{"RSASHA256-3072", AlgRSASHA256, 3072},
		{"RSASHA512-2048", AlgRSASHA512, 2048},
		{"ECDSAP256", AlgECDSAP256SHA256, 0},
		{"ECDSAP384", AlgECDSAP384SHA384, 0},
		{"ED25519", AlgED25519, 0},
		{"ED448", AlgED448, 0},
	}

	// Also verify RSA-4096 in a dedicated subtest below to keep the main matrix fast under -race.
	formats := []ExportFormat{
		ExportPKCS8EncryptedPEM,
		ExportPKCS8PEM,
		ExportBINDPrivate,
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig, err := GenerateKeyWithAlgorithm(tc.alg, tc.bits)
			must(t, err)
			defer orig.Clear()

			wantPub := orig.Public()
			wantDS256 := wantPub.DS(lowerOrigin)
			wantDS384 := wantPub.DS384(lowerOrigin)
			wantBase := fmt.Sprintf("Kexample.com.+%03d+%05d", wantPub.Algorithm(), wantPub.Tag())

			for _, format := range formats {
				t.Run(string(format), func(t *testing.T) {
					var exportPass []byte
					if format == ExportPKCS8EncryptedPEM {
						exportPass = passphrase
					}
					exp, err := ExportPrivateKey(orig, origin, format, exportPass)
					must(t, err)
					defer exp.Clear()

					if exp.Format != format || exp.Algorithm != tc.alg || exp.KeyTag != wantPub.Tag() || exp.KeyBits != wantPub.KeyBits() {
						t.Fatalf("unexpected metadata: %+v", exp)
					}
					if exp.FilenameBase != wantBase {
						t.Fatalf("FilenameBase = %q, want %q", exp.FilenameBase, wantBase)
					}
					if len(exp.PrivatePEM) == 0 {
						t.Fatal("empty PrivatePEM")
					}
					if format == ExportBINDPrivate {
						if len(exp.PublicPEM) == 0 {
							t.Fatal("empty PublicPEM for BIND format")
						}
						if !strings.HasPrefix(string(exp.PublicPEM), "example.com. IN DNSKEY 257 3 ") {
							t.Fatalf("unexpected BIND .key line: %q", string(exp.PublicPEM))
						}
						if !strings.Contains(string(exp.PrivatePEM), "Private-key-format: v1.3\n") {
							t.Fatal("missing Private-key-format: v1.3 header")
						}
					} else if len(exp.PublicPEM) != 0 {
						t.Fatalf("unexpected PublicPEM for %s", format)
					}

					// Import back: omit Algorithm when unambiguous (non-RSA PEM or BIND).
					opts := ImportKeyOptions{Passphrase: exportPass}
					if IsRSA(tc.alg) && format != ExportBINDPrivate {
						opts.Algorithm = tc.alg
					}
					if format == ExportBINDPrivate {
						opts.PublicKey = exp.PublicPEM
					}

					imported, err := ImportPrivateKey(exp.PrivatePEM, opts)
					must(t, err)
					defer imported.Clear()

					if imported.Public() != wantPub {
						t.Fatalf("public key mismatch: got %v, want %v", imported.Public(), wantPub)
					}
					if imported.Public().Tag() != wantPub.Tag() {
						t.Fatalf("key tag mismatch: got %d, want %d", imported.Public().Tag(), wantPub.Tag())
					}
					if !bytes.Equal(imported.Public().DS(lowerOrigin), wantDS256) {
						t.Fatal("DS SHA-256 mismatch")
					}
					if !bytes.Equal(imported.Public().DS384(lowerOrigin), wantDS384) {
						t.Fatal("DS SHA-384 mismatch")
					}
					if !bytes.Equal(imported.Secret(), orig.Secret()) {
						t.Fatal("secret mismatch after round-trip")
					}

					// Also verify BIND import without PublicKey derives the exact same PublicKey.
					if format == ExportBINDPrivate {
						derived, err := ImportPrivateKey(exp.PrivatePEM, ImportKeyOptions{})
						must(t, err)
						defer derived.Clear()
						if derived.Public() != wantPub {
							t.Fatal("derived public key mismatch without PublicKey option")
						}
					}

					// Sign a zone with the imported key and validate independently via validate package.
					cfg := Config{Denial: NSEC3, Keys: []*PrivateKey{imported}}
					zone := newZone(t, lowerOrigin, setsOf(t, lowerOrigin, zoneLines), cfg)
					z, _ := signAll(t, zone, cfg, nil, testNow)
					checkZone(t, z, testNow)
					_, dnskeyAns, _ := z.answer(t, lowerOrigin, dns.TypeDNSKEY)
					if _, err := validate.TrustedKeys(lowerOrigin, [][]byte{wantDS256}, dnskeyAns, testNow); err != nil {
						t.Fatalf("TrustedKeys SHA-256 failed: %v", err)
					}
					if _, err := validate.TrustedKeys(lowerOrigin, [][]byte{wantDS384}, dnskeyAns, testNow); err != nil {
						t.Fatalf("TrustedKeys SHA-384 failed: %v", err)
					}
					if got := checkAnswer(t, z, mustName(t, "www.example.com"), dns.TypeA); got != validate.Positive {
						t.Fatalf("www A validation = %q, want Positive", got)
					}
				})
			}
		})
	}
}

func TestRSA4096ExportImportRoundTrip(t *testing.T) {
	origin := mustName(t, ".")
	k, err := GenerateKeyWithAlgorithm(AlgRSASHA512, 4096)
	must(t, err)
	defer k.Clear()

	exp, err := ExportPrivateKey(k, origin, ExportBINDPrivate, nil)
	must(t, err)
	defer exp.Clear()

	wantBase := fmt.Sprintf("K.+010+%05d", k.Public().Tag())
	if exp.FilenameBase != wantBase {
		t.Fatalf("root FilenameBase = %q, want %q", exp.FilenameBase, wantBase)
	}

	got, err := ImportPrivateKey(exp.PrivatePEM, ImportKeyOptions{PublicKey: exp.PublicPEM})
	must(t, err)
	defer got.Clear()
	if got.Public() != k.Public() || got.Public().KeyBits() != 4096 {
		t.Fatalf("RSA-4096 round-trip mismatch: bits=%d", got.Public().KeyBits())
	}

	// Also verify PKCS#8 PEM round-trip for RSA-4096.
	expPEM, err := ExportPrivateKey(k, origin, ExportPKCS8PEM, nil)
	must(t, err)
	defer expPEM.Clear()
	gotPEM, err := ImportPrivateKey(expPEM.PrivatePEM, ImportKeyOptions{Algorithm: AlgRSASHA512})
	must(t, err)
	defer gotPEM.Clear()
	if gotPEM.Public() != k.Public() {
		t.Fatal("RSA-4096 PKCS#8 round-trip mismatch")
	}
}

func TestImportSEC1AndPKCS1AndPBES2Interop(t *testing.T) {
	pass := []byte("super-secret-passphrase-123")

	t.Run("SEC1_EC_P256_and_P384", func(t *testing.T) {
		for _, tc := range []struct {
			curve elliptic.Curve
			alg   uint8
		}{
			{elliptic.P256(), AlgECDSAP256SHA256},
			{elliptic.P384(), AlgECDSAP384SHA384},
		} {
			ecKey, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			must(t, err)
			der, err := x509.MarshalECPrivateKey(ecKey)
			must(t, err)
			defer clear(der)
			sec1PEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeECPrivateKey, Bytes: der})
			defer clear(sec1PEM)

			// Infer algorithm automatically.
			k, err := ImportPrivateKey(sec1PEM, ImportKeyOptions{})
			must(t, err)
			defer k.Clear()
			if k.Public().Algorithm() != tc.alg {
				t.Fatalf("inferred alg = %d, want %d", k.Public().Algorithm(), tc.alg)
			}
			// Explicit matching algorithm succeeds.
			k2, err := ImportPrivateKey(sec1PEM, ImportKeyOptions{Algorithm: tc.alg})
			must(t, err)
			defer k2.Clear()
			if k2.Public() != k.Public() {
				t.Fatal("SEC1 explicit algorithm public key mismatch")
			}
			// Mismatched algorithm fails.
			otherAlg := AlgED25519
			if _, err := ImportPrivateKey(sec1PEM, ImportKeyOptions{Algorithm: otherAlg}); !errors.Is(err, ErrAlgorithmMismatch) {
				t.Fatalf("mismatched alg = %v, want ErrAlgorithmMismatch", err)
			}
		}
	})

	t.Run("PKCS1_RSA", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		must(t, err)
		defer clearRSAKey(rsaKey)
		der := x509.MarshalPKCS1PrivateKey(rsaKey)
		defer clear(der)
		pkcs1PEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeRSAPrivateKey, Bytes: der})
		defer clear(pkcs1PEM)

		// Omitting Algorithm for RSA PEM must fail with ErrAlgorithmRequired.
		if _, err := ImportPrivateKey(pkcs1PEM, ImportKeyOptions{}); !errors.Is(err, ErrAlgorithmRequired) {
			t.Fatalf("RSA PEM without algorithm = %v, want ErrAlgorithmRequired", err)
		}
		// Non-RSA algorithm must fail with ErrAlgorithmMismatch.
		if _, err := ImportPrivateKey(pkcs1PEM, ImportKeyOptions{Algorithm: AlgECDSAP256SHA256}); !errors.Is(err, ErrAlgorithmMismatch) {
			t.Fatalf("RSA PEM with ECDSA alg = %v, want ErrAlgorithmMismatch", err)
		}
		for _, alg := range []uint8{AlgRSASHA256, AlgRSASHA512} {
			k, err := ImportPrivateKey(pkcs1PEM, ImportKeyOptions{Algorithm: alg})
			must(t, err)
			if k.Public().Algorithm() != alg || k.Public().KeyBits() != 2048 {
				t.Fatalf("PKCS#1 RSA alg=%d bits=%d", k.Public().Algorithm(), k.Public().KeyBits())
			}
			k.Clear()
		}
	})

	t.Run("PBES2_CBC_OpenSSL_matrix", func(t *testing.T) {
		_, edPriv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		defer clear(edPriv)
		der, err := MarshalAnyPrivateKeyPKCS8(edPriv)
		must(t, err)
		defer clear(der)

		combos := []struct {
			name    string
			cipher  asn1.ObjectIdentifier
			prf     asn1.ObjectIdentifier
			omitPRF bool
			keyLen  int
		}{
			{"AES256CBC-SHA256", oidAES256CBC, oidHMACWithSHA256, false, 0},
			{"AES256CBC-SHA512-KeyLen", oidAES256CBC, oidHMACWithSHA512, false, 32},
			{"AES256CBC-SHA1", oidAES256CBC, oidHMACWithSHA1, false, 0},
			{"AES256CBC-DefaultPRF", oidAES256CBC, oidHMACWithSHA1, true, 0},
			{"AES128CBC-SHA256", oidAES128CBC, oidHMACWithSHA256, false, 0},
			{"AES128CBC-SHA512-KeyLen", oidAES128CBC, oidHMACWithSHA512, false, 16},
			{"AES128CBC-DefaultPRF", oidAES128CBC, oidHMACWithSHA1, true, 0},
		}
		for _, tc := range combos {
			t.Run(tc.name, func(t *testing.T) {
				encPEM := makePBES2CBCPEM(t, der, pass, tc.cipher, tc.prf, tc.omitPRF, tc.keyLen, 1000, false)
				gotDER, err := DecryptPKCS8PEM(encPEM, pass)
				must(t, err)
				defer clear(gotDER)
				if !bytes.Equal(gotDER, der) {
					t.Fatal("decrypted DER mismatch")
				}
				k, err := ImportPrivateKey(encPEM, ImportKeyOptions{Passphrase: pass})
				must(t, err)
				defer k.Clear()
				if k.Public().Algorithm() != AlgED25519 {
					t.Fatalf("alg = %d, want 15", k.Public().Algorithm())
				}
				// Wrong passphrase must fail with ErrDecryptFailed.
				if _, err := DecryptPKCS8PEM(encPEM, []byte("wrong-passphrase-value")); !errors.Is(err, ErrDecryptFailed) {
					t.Fatalf("wrong passphrase = %v, want ErrDecryptFailed", err)
				}
			})
		}

		// Corrupted PKCS#7 padding must fail with ErrDecryptFailed (never leaking padding details).
		badPadPEM := makePBES2CBCPEM(t, der, pass, oidAES256CBC, oidHMACWithSHA256, false, 0, 1000, true)
		if _, err := DecryptPKCS8PEM(badPadPEM, pass); !errors.Is(err, ErrDecryptFailed) {
			t.Fatalf("corrupt padding = %v, want ErrDecryptFailed", err)
		}
		// Non-ASN.1 plaintext inside valid CBC padding must also fail with ErrDecryptFailed.
		notASN1PEM := makePBES2CBCPEM(t, []byte("not-asn1-sequence"), pass, oidAES256CBC, oidHMACWithSHA256, false, 0, 1000, false)
		if _, err := DecryptPKCS8PEM(notASN1PEM, pass); !errors.Is(err, ErrDecryptFailed) {
			t.Fatalf("non-ASN1 CBC plaintext = %v, want ErrDecryptFailed", err)
		}
	})

	t.Run("PBES2_GCM_DefaultICVLen12_and_ICV14", func(t *testing.T) {
		_, edPriv, err := ed448.GenerateKey(rand.Reader)
		must(t, err)
		defer clear(edPriv)
		der, err := MarshalAnyPrivateKeyPKCS8(edPriv)
		must(t, err)
		defer clear(der)

		for _, tagLen := range []int{12, 14, 16} {
			salt := make([]byte, 16)
			nonce := make([]byte, 12)
			_, _ = rand.Read(salt)
			_, _ = rand.Read(nonce)
			dk, err := pbkdf2.Key(sha256.New, string(pass), salt, 1000, 32)
			must(t, err)
			blk, err := aes.NewCipher(dk)
			must(t, err)
			clear(dk)
			aead, err := cipher.NewGCMWithTagSize(blk, tagLen)
			must(t, err)
			ct := aead.Seal(nil, nonce, der, nil)

			kdfBytes, err := asn1.Marshal(pbkdf2ParamsMarshal{
				Salt:           salt,
				IterationCount: 1000,
				PRF:            pkix.AlgorithmIdentifier{Algorithm: oidHMACWithSHA256, Parameters: asn1.NullRawValue},
			})
			must(t, err)
			// When tagLen == 12, asn1:"optional,default:12" omits ICVLen on the wire (RFC 5084 §3.2).
			gcmBytes, err := asn1.Marshal(gcmParameters{Nonce: nonce, ICVLen: tagLen})
			must(t, err)
			pbes2Bytes, err := asn1.Marshal(pbes2Params{
				KDF:       pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdfBytes}},
				EncScheme: pkix.AlgorithmIdentifier{Algorithm: oidAES256GCM, Parameters: asn1.RawValue{FullBytes: gcmBytes}},
			})
			must(t, err)
			encInfoBytes, err := asn1.Marshal(encryptedPrivateKeyInfo{
				Algo:          pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: pbes2Bytes}},
				EncryptedData: ct,
			})
			must(t, err)
			encPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeEncryptedPrivateKey, Bytes: encInfoBytes})

			k, err := ImportPrivateKey(encPEM, ImportKeyOptions{Passphrase: pass})
			must(t, err)
			if k.Public().Algorithm() != AlgED448 {
				t.Fatalf("tagLen=%d alg=%d, want 16", tagLen, k.Public().Algorithm())
			}
			k.Clear()
		}
	})
}

func TestOpenSSLCLIInteropIfAvailable(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl binary not found in PATH")
	}
	ctx := t.Context()
	phrase := []byte("openssl-interop-test-phrase")

	// 1. Generate Ed448 in OpenSSL, encrypt with PBES2 AES-256-CBC + HMAC-SHA256, import in udns-server.
	gen := exec.CommandContext(ctx, "openssl", "genpkey", "-algorithm", "ED448")
	plainPEM, err := gen.Output()
	if err != nil {
		t.Skipf("openssl genpkey ED448 unavailable: %v", err)
	}
	defer clear(plainPEM)

	enc := exec.CommandContext(ctx, "openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256",
		"-iter", "2000", "-passout", "pass:openssl-interop-test-phrase")
	enc.Stdin = bytes.NewReader(plainPEM)
	encPEM, err := enc.Output()
	must(t, err)

	kPlain, err := ImportPrivateKey(plainPEM, ImportKeyOptions{})
	must(t, err)
	defer kPlain.Clear()

	kEnc, err := ImportPrivateKey(encPEM, ImportKeyOptions{Passphrase: phrase})
	must(t, err)
	defer kEnc.Clear()

	if kPlain.Public() != kEnc.Public() || kPlain.Public().Algorithm() != AlgED448 {
		t.Fatal("OpenSSL Ed448 plain vs encrypted key mismatch")
	}

	// 2. Export our Ed448 key to PKCS#8 PEM and verify OpenSSL reads it cleanly.
	exp, err := ExportPrivateKey(kPlain, mustName(t, "example.com"), ExportPKCS8PEM, nil)
	must(t, err)
	defer exp.Clear()

	check := exec.CommandContext(ctx, "openssl", "pkey", "-check", "-noout")
	check.Stdin = bytes.NewReader(exp.PrivatePEM)
	if out, err := check.CombinedOutput(); err != nil {
		t.Fatalf("openssl pkey -check rejected exported Ed448 PKCS#8: %v (%s)", err, string(out))
	}
}

func TestMarshalAndParseAnyPrivateKeyPEM(t *testing.T) {
	pass := []byte("any-key-passphrase-12345")

	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(t, err)
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	defer clearRSAKey(rsa2048)
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(ed25519Key)
	_, ed448Key, err := ed448.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(ed448Key)

	keys := []struct {
		name string
		key  crypto.PrivateKey
	}{
		{"ECDSA-P256", ec256},
		{"ECDSA-P384", ec384},
		{"RSA-2048", rsa2048},
		{"Ed25519", ed25519Key},
		{"Ed25519-ptr", &ed25519Key},
		{"Ed448", ed448Key},
		{"Ed448-ptr", &ed448Key},
	}

	for _, tc := range keys {
		t.Run(tc.name, func(t *testing.T) {
			der, err := MarshalAnyPrivateKeyPKCS8(tc.key)
			must(t, err)
			defer clear(der)

			plainPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: der})
			defer clear(plainPEM)
			parsed, err := ParseAnyPrivateKeyPEM(plainPEM, nil)
			must(t, err)
			clearCryptoPrivateKey(parsed)

			encPEM, err := encryptPKCS8PEMWithIter(der, pass, 1000)
			must(t, err)
			parsedEnc, err := ParseAnyPrivateKeyPEM(encPEM, pass)
			must(t, err)
			clearCryptoPrivateKey(parsedEnc)
		})
	}

	// Reject unsupported/invalid keys in MarshalAnyPrivateKeyPKCS8.
	ec224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	must(t, err)
	ec521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	must(t, err)
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: intentionally weak RSA key to test rejection
	must(t, err)
	defer clearRSAKey(weakRSA)
	x25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)

	otherEC256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	badEC := *ec256
	badEC.PublicKey = otherEC256.PublicKey
	badEd25519 := bytes.Clone(ed25519Key)
	badEd25519[len(badEd25519)-1] ^= 1
	badEd448 := bytes.Clone(ed448Key)
	badEd448[len(badEd448)-1] ^= 1
	var nilEd25519 *ed25519.PrivateKey
	var nilEd448 *ed448.PrivateKey
	var nilEC *ecdsa.PrivateKey
	var nilRSA *rsa.PrivateKey
	badEvenRSA := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: rsa2048.N, E: 2}, D: rsa2048.D, Primes: rsa2048.Primes}
	multiPrimeRSA := &rsa.PrivateKey{PublicKey: rsa2048.PublicKey, D: rsa2048.D, Primes: []*big.Int{rsa2048.Primes[0], rsa2048.Primes[1], big.NewInt(3)}}

	for name, bad := range map[string]crypto.PrivateKey{
		"nil":            nil,
		"nil-ec":         nilEC,
		"nil-rsa":        nilRSA,
		"nil-ed25519":    nilEd25519,
		"nil-ed448":      nilEd448,
		"P224":           ec224,
		"P521":           ec521,
		"bad-EC-pub":     &badEC,
		"weak-RSA-1024":  weakRSA,
		"even-E-RSA":     badEvenRSA,
		"3prime-RSA":     multiPrimeRSA,
		"bad-Ed25519":    ed25519.PrivateKey(badEd25519),
		"short-Ed25519":  ed25519.PrivateKey([]byte{1, 2, 3}),
		"bad-Ed448":      ed448.PrivateKey(badEd448),
		"short-Ed448":    ed448.PrivateKey([]byte{1, 2, 3}),
		"X25519":         x25519Key,
		"string-garbage": "not-a-key",
	} {
		if _, err := MarshalAnyPrivateKeyPKCS8(bad); err == nil {
			t.Errorf("MarshalAnyPrivateKeyPKCS8(%s) succeeded, want error", name)
		}
	}

	// ParseAnyPrivateKeyPEM rejects P-521 PKCS#8, P-224 SEC1, X25519 PKCS#8, weak RSA PKCS#8/PKCS#1.
	for name, derFn := range map[string]func() (string, []byte){
		"P521-PKCS8": func() (string, []byte) {
			d, err := x509.MarshalPKCS8PrivateKey(ec521)
			must(t, err)
			return pemTypePrivateKey, d
		},
		"P224-SEC1": func() (string, []byte) {
			d, err := x509.MarshalECPrivateKey(ec224)
			must(t, err)
			return pemTypeECPrivateKey, d
		},
		"X25519-PKCS8": func() (string, []byte) {
			d, err := x509.MarshalPKCS8PrivateKey(x25519Key)
			must(t, err)
			return pemTypePrivateKey, d
		},
		"weak-RSA-PKCS8": func() (string, []byte) {
			d, err := x509.MarshalPKCS8PrivateKey(weakRSA)
			must(t, err)
			return pemTypePrivateKey, d
		},
		"weak-RSA-PKCS1": func() (string, []byte) {
			return pemTypeRSAPrivateKey, x509.MarshalPKCS1PrivateKey(weakRSA)
		},
	} {
		blkType, der := derFn()
		p := pem.EncodeToMemory(&pem.Block{Type: blkType, Bytes: der})
		if _, err := ParseAnyPrivateKeyPEM(p, nil); err == nil {
			t.Errorf("ParseAnyPrivateKeyPEM(%s) succeeded, want error", name)
		}
	}
}

func TestEd448PKCS8V2AndErrorCases(t *testing.T) {
	pub, priv, err := ed448.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(priv)

	inner, err := asn1.Marshal(priv.Seed())
	must(t, err)
	defer clear(inner)

	// RFC 5958 v2 with optional attributes [0] and publicKey [1].
	type v2Key struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
		Attrs      asn1.RawValue `asn1:"optional,tag:0"`
		PublicKey  asn1.RawValue `asn1:"optional,tag:1"`
	}
	pubBits := append([]byte{0}, pub...)
	v2DER, err := asn1.Marshal(v2Key{
		Version:    1,
		Algo:       pkix.AlgorithmIdentifier{Algorithm: oidEd448},
		PrivateKey: inner,
		Attrs:      asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: nil},
		PublicKey:  asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: false, Bytes: pubBits},
	})
	must(t, err)
	v2PEM := pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: v2DER})
	k, err := ImportPrivateKey(v2PEM, ImportKeyOptions{})
	must(t, err)
	if k.Public().Algorithm() != AlgED448 {
		t.Fatalf("v2 Ed448 alg=%d", k.Public().Algorithm())
	}
	k.Clear()

	// Wrong publicKey [1] must be rejected.
	badPubBits := bytes.Clone(pubBits)
	badPubBits[len(badPubBits)-1] ^= 1
	badV2DER, err := asn1.Marshal(v2Key{
		Version:    1,
		Algo:       pkix.AlgorithmIdentifier{Algorithm: oidEd448},
		PrivateKey: inner,
		PublicKey:  asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: false, Bytes: badPubBits},
	})
	must(t, err)
	if _, err := ParseAnyPrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: badV2DER}), nil); !errors.Is(err, ErrPrivateKey) {
		t.Fatalf("mismatched v2 Ed448 pubkey = %v, want ErrPrivateKey", err)
	}

	// Non-absent algorithm parameters (NULL) must be rejected per RFC 8410 §3.
	nullParamDER, err := asn1.Marshal(pkcs8PrivateKeyMarshal{
		Version:    0,
		Algo:       pkix.AlgorithmIdentifier{Algorithm: oidEd448, Parameters: asn1.NullRawValue},
		PrivateKey: inner,
	})
	must(t, err)
	if _, err := ParseAnyPrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: nullParamDER}), nil); !errors.Is(err, ErrPrivateKey) {
		t.Fatalf("Ed448 with NULL params = %v, want ErrPrivateKey", err)
	}

	// Wrong seed length inside CurvePrivateKey must be rejected.
	badSeedInner, err := asn1.Marshal(make([]byte, 32))
	must(t, err)
	badSeedDER, err := asn1.Marshal(pkcs8PrivateKeyMarshal{
		Version:    0,
		Algo:       pkix.AlgorithmIdentifier{Algorithm: oidEd448},
		PrivateKey: badSeedInner,
	})
	must(t, err)
	if _, err := ParseAnyPrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: badSeedDER}), nil); !errors.Is(err, ErrPrivateKey) {
		t.Fatalf("Ed448 with 32B seed = %v, want ErrPrivateKey", err)
	}
}

func TestPBES2ValidationErrors(t *testing.T) {
	k := testKey(t, 1)
	exp, err := ExportPrivateKey(k, mustName(t, "example.com"), ExportPKCS8PEM, nil)
	must(t, err)
	defer exp.Clear()
	blk, _ := pem.Decode(exp.PrivatePEM)
	validDER := blk.Bytes
	pass := []byte("valid-long-passphrase-123")

	// Short passphrase on encrypt.
	if _, err := EncryptPKCS8PEM(validDER, []byte("short11char")); !errors.Is(err, ErrPassphraseTooShort) {
		t.Fatalf("short pass EncryptPKCS8PEM = %v, want ErrPassphraseTooShort", err)
	}
	if _, err := ExportPrivateKey(k, mustName(t, "example.com"), ExportPKCS8EncryptedPEM, []byte("too-short")); !errors.Is(err, ErrPassphraseTooShort) {
		t.Fatalf("short pass ExportPrivateKey = %v, want ErrPassphraseTooShort", err)
	}
	if _, err := EncryptPKCS8PEM(nil, pass); !errors.Is(err, ErrInvalidKeyFormat) {
		t.Fatalf("empty DER EncryptPKCS8PEM = %v, want ErrInvalidKeyFormat", err)
	}
	if _, err := EncryptPKCS8PEM(make([]byte, maxKeyImportBytes+1), pass); !errors.Is(err, ErrInvalidKeyFormat) {
		t.Fatalf("oversized DER EncryptPKCS8PEM = %v, want ErrInvalidKeyFormat", err)
	}

	// Empty passphrase on decrypt.
	encPEM, err := encryptPKCS8PEMWithIter(validDER, pass, 1000)
	must(t, err)
	if _, err := DecryptPKCS8PEM(encPEM, nil); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("empty pass DecryptPKCS8PEM = %v, want ErrPassphraseRequired", err)
	}
	// Wrong passphrase on AES-256-GCM.
	if _, err := DecryptPKCS8PEM(encPEM, []byte("wrong-passphrase-123")); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("wrong pass GCM DecryptPKCS8PEM = %v, want ErrDecryptFailed", err)
	}
	// Non-encrypted PEM block passed to DecryptPKCS8PEM.
	if _, err := DecryptPKCS8PEM(exp.PrivatePEM, pass); !errors.Is(err, ErrInvalidKeyFormat) {
		t.Fatalf("plain PEM to DecryptPKCS8PEM = %v, want ErrInvalidKeyFormat", err)
	}
	// Oversized input (> 1 MiB).
	if _, err := DecryptPKCS8PEM(make([]byte, maxKeyImportBytes+1), pass); !errors.Is(err, ErrInvalidKeyFormat) {
		t.Fatalf("oversized DecryptPKCS8PEM = %v, want ErrInvalidKeyFormat", err)
	}
	// Multiple PEM blocks rejected.
	doublePEM := append(bytes.Clone(exp.PrivatePEM), exp.PrivatePEM...)
	if _, err := ParseAnyPrivateKeyPEM(doublePEM, nil); !errors.Is(err, ErrInvalidKeyFormat) {
		t.Fatalf("double PEM = %v, want ErrInvalidKeyFormat", err)
	}
	// Legacy RFC 1421 PEM headers rejected.
	legacyPEM := pem.EncodeToMemory(&pem.Block{
		Type:    pemTypeECPrivateKey,
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899AABBCCDDEEFF"},
		Bytes:   []byte{1, 2, 3, 4},
	})
	if _, err := ParseAnyPrivateKeyPEM(legacyPEM, pass); !errors.Is(err, ErrInvalidKeyFormat) {
		t.Fatalf("legacy PEM = %v, want ErrInvalidKeyFormat", err)
	}
	// Unknown PEM block type rejected.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	if _, err := ParseAnyPrivateKeyPEM(certPEM, nil); !errors.Is(err, ErrInvalidKeyFormat) {
		t.Fatalf("CERTIFICATE PEM = %v, want ErrInvalidKeyFormat", err)
	}

	// Helper to wrap raw PBES2 EncryptedPrivateKeyInfo DER.
	wrapEnc := func(algo pkix.AlgorithmIdentifier, data []byte) []byte {
		b, err := asn1.Marshal(encryptedPrivateKeyInfo{Algo: algo, EncryptedData: data})
		must(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: pemTypeEncryptedPrivateKey, Bytes: b})
	}
	wrapPBES2 := func(kdf, enc pkix.AlgorithmIdentifier, data []byte) []byte {
		p, err := asn1.Marshal(pbes2Params{KDF: kdf, EncScheme: enc})
		must(t, err)
		return wrapEnc(pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: p}}, data)
	}
	goodKDF := func(salt []byte, iter int, keyLen int, prf pkix.AlgorithmIdentifier) pkix.AlgorithmIdentifier {
		type kdfP struct {
			Salt   []byte
			Iter   int
			KeyLen int                      `asn1:"optional"`
			PRF    pkix.AlgorithmIdentifier `asn1:"optional"`
		}
		b, err := asn1.Marshal(kdfP{Salt: salt, Iter: iter, KeyLen: keyLen, PRF: prf})
		must(t, err)
		return pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: b}}
	}
	goodGCM := func(nonce []byte, icv int) pkix.AlgorithmIdentifier {
		b, err := asn1.Marshal(gcmParameters{Nonce: nonce, ICVLen: icv})
		must(t, err)
		return pkix.AlgorithmIdentifier{Algorithm: oidAES256GCM, Parameters: asn1.RawValue{FullBytes: b}}
	}
	sha256PRF := pkix.AlgorithmIdentifier{Algorithm: oidHMACWithSHA256, Parameters: asn1.NullRawValue}
	salt16 := bytes.Repeat([]byte{0x11}, 16)
	nonce12 := bytes.Repeat([]byte{0x22}, 12)

	badPBES2 := map[string][]byte{
		"not-PBES2-oid": wrapEnc(pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2}, []byte{1}),
		"not-PBKDF2-kdf": wrapPBES2(
			pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.NullRawValue},
			goodGCM(nonce12, 16),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"unsupported-cipher": wrapPBES2(
			goodKDF(salt16, 100, 0, sha256PRF),
			pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3, 4}, Parameters: asn1.NullRawValue},
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"iter-zero": wrapPBES2(
			goodKDF(salt16, 0, 0, sha256PRF),
			goodGCM(nonce12, 16),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"iter-negative": wrapPBES2(
			goodKDF(salt16, -5, 0, sha256PRF),
			goodGCM(nonce12, 16),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"iter-too-high": wrapPBES2(
			goodKDF(salt16, pbes2MaxIterations+1, 0, sha256PRF),
			goodGCM(nonce12, 16),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"empty-salt": wrapPBES2(
			goodKDF(nil, 100, 0, sha256PRF),
			goodGCM(nonce12, 16),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"mismatched-keyLen": wrapPBES2(
			goodKDF(salt16, 100, 16, sha256PRF),
			goodGCM(nonce12, 16),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"unsupported-prf": wrapPBES2(
			goodKDF(salt16, 100, 0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3}, Parameters: asn1.NullRawValue}),
			goodGCM(nonce12, 16),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"bad-prf-params": wrapPBES2(
			goodKDF(salt16, 100, 0, pkix.AlgorithmIdentifier{Algorithm: oidHMACWithSHA256, Parameters: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagInteger, Bytes: []byte{1}}}),
			goodGCM(nonce12, 16),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"bad-gcm-nonce": wrapPBES2(
			goodKDF(salt16, 100, 0, sha256PRF),
			goodGCM([]byte{1, 2, 3}, 16),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"bad-gcm-icv-low": wrapPBES2(
			goodKDF(salt16, 100, 0, sha256PRF),
			goodGCM(nonce12, 8),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"bad-gcm-icv-high": wrapPBES2(
			goodKDF(salt16, 100, 0, sha256PRF),
			goodGCM(nonce12, 20),
			bytes.Repeat([]byte{0xaa}, 32),
		),
		"short-gcm-ciphertext": wrapPBES2(
			goodKDF(salt16, 100, 0, sha256PRF),
			goodGCM(nonce12, 16),
			[]byte{1, 2, 3},
		),
		"bad-cbc-iv": func() []byte {
			ivBad, _ := asn1.Marshal([]byte{1, 2, 3})
			return wrapPBES2(
				goodKDF(salt16, 100, 0, sha256PRF),
				pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivBad}},
				bytes.Repeat([]byte{0xaa}, 32),
			)
		}(),
		"unaligned-cbc-ciphertext": func() []byte {
			iv16, _ := asn1.Marshal(salt16)
			return wrapPBES2(
				goodKDF(salt16, 100, 0, sha256PRF),
				pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: iv16}},
				bytes.Repeat([]byte{0xaa}, 17),
			)
		}(),
	}

	for name, pemData := range badPBES2 {
		if _, err := DecryptPKCS8PEM(pemData, pass); err == nil {
			t.Errorf("DecryptPKCS8PEM(%s) succeeded, want error", name)
		}
	}
}

func TestImportBINDValidationAndPublicKeyCrossCheck(t *testing.T) {
	origin := mustName(t, "example.com")
	k, err := GenerateKeyWithAlgorithm(AlgECDSAP256SHA256, 0)
	must(t, err)
	defer k.Clear()

	exp, err := ExportPrivateKey(k, origin, ExportBINDPrivate, nil)
	must(t, err)
	defer exp.Clear()

	// BIND v1.3 with CRLF, comments, numeric-only Algorithm, and lifecycle timestamps.
	b64Secret := base64.StdEncoding.EncodeToString(k.Secret())
	bindWithMeta := "; comment line\r\nPrivate-key-format: v1.3\r\nAlgorithm: 13\r\nPrivateKey: " + b64Secret + "\r\nCreated: 20260101000000\r\nPublish: 20260101000000\r\nActivate: 20260101000000\r\n"
	got, err := ImportPrivateKey([]byte(bindWithMeta), ImportKeyOptions{})
	must(t, err)
	if got.Public() != k.Public() {
		t.Fatal("BIND with metadata/CRLF mismatch")
	}
	got.Clear()

	// Cross-check PublicKey formats: wire DNSKEY, multiline .key with comments/TTL/parens, bare RDATA.
	wirePub := k.Public().AppendData(nil)
	rdataText := string(dns.AppendData(nil, dns.TypeDNSKEY, wirePub))
	fields := strings.Fields(rdataText)
	multilineKey := "; This is a key-signing key\nexample.com. 3600 IN DNSKEY " + fields[0] + " " + fields[1] + " " + fields[2] + " (\n  " + fields[3][:20] + "\n  " + fields[3][20:] + "\n) ; key id\n"

	for name, pubInput := range map[string][]byte{
		"wire":       wirePub,
		"bind-line":  exp.PublicPEM,
		"multiline":  []byte(multilineKey),
		"bare-rdata": []byte(rdataText),
		"no-class":   []byte("example.com. DNSKEY " + rdataText),
	} {
		imp, err := ImportPrivateKey(exp.PrivatePEM, ImportKeyOptions{PublicKey: pubInput})
		must(t, err)
		if imp.Public() != k.Public() {
			t.Fatalf("PublicKey(%s) mismatch", name)
		}
		imp.Clear()
	}

	// Mismatched PublicKey must fail with ErrPublicKeyMismatch.
	other, err := GenerateKeyWithAlgorithm(AlgECDSAP256SHA256, 0, k.Public())
	must(t, err)
	defer other.Clear()
	if _, err := ImportPrivateKey(exp.PrivatePEM, ImportKeyOptions{PublicKey: other.Public().AppendData(nil)}); !errors.Is(err, ErrPublicKeyMismatch) {
		t.Fatalf("mismatched PublicKey = %v, want ErrPublicKeyMismatch", err)
	}

	// ZSK (flags 256) and malformed PublicKey must fail with ErrPublicKey.
	zskLine := "example.com. IN DNSKEY 256 3 " + fields[2] + " " + fields[3] + "\n"
	for name, badPub := range map[string][]byte{
		"zsk-256":          []byte(zskLine),
		"unclosed-paren":   []byte("example.com. IN DNSKEY ( 257 3 13 " + fields[3]),
		"nested-paren":     []byte("example.com. IN DNSKEY (( 257 3 13 " + fields[3] + " ))"),
		"unopened-paren":   []byte("example.com. IN DNSKEY 257 3 13 " + fields[3] + " )"),
		"two-records":      append(bytes.Clone(exp.PublicPEM), exp.PublicPEM...),
		"bad-class":        []byte("example.com. CH DNSKEY " + rdataText),
		"garbage-text":     []byte("not a valid dnskey"),
		"oversized-pubkey": make([]byte, maxKeyImportBytes+1),
	} {
		if _, err := ImportPrivateKey(exp.PrivatePEM, ImportKeyOptions{PublicKey: badPub}); !errors.Is(err, ErrPublicKey) {
			t.Errorf("bad PublicKey(%s) = %v, want ErrPublicKey", name, err)
		}
	}

	// Obsolete RFC 8624 algorithms (1, 5, 7) must be rejected.
	for _, obs := range []uint8{1, 5, 7} {
		if _, err := ImportPrivateKey(exp.PrivatePEM, ImportKeyOptions{Algorithm: obs}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("opts.Algorithm=%d -> %v, want ErrUnsupportedAlgorithm", obs, err)
		}
		obsBIND := fmt.Sprintf("Private-key-format: v1.3\nAlgorithm: %d\nPrivateKey: %s\n", obs, b64Secret)
		if _, err := ImportPrivateKey([]byte(obsBIND), ImportKeyOptions{}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("BIND Algorithm=%d -> %v, want ErrUnsupportedAlgorithm", obs, err)
		}
	}

	// Corrupted BIND RSA CRT parameters and weak 1024-bit BIND RSA must be rejected.
	rsa2048, err := GenerateKeyWithAlgorithm(AlgRSASHA256, 2048)
	must(t, err)
	defer rsa2048.Clear()
	expRSA, err := ExportPrivateKey(rsa2048, origin, ExportBINDPrivate, nil)
	must(t, err)
	defer expRSA.Clear()

	for _, field := range []string{"PrivateExponent", "Prime1", "Prime2", "Exponent1", "Exponent2", "Coefficient"} {
		lines := strings.Split(string(expRSA.PrivatePEM), "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, field+": ") {
				lines[i] = field + ": AQAB"
			}
		}
		corrupt := strings.Join(lines, "\n")
		if _, err := ImportPrivateKey([]byte(corrupt), ImportKeyOptions{}); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("BIND RSA with corrupted %s = %v, want ErrPrivateKey", field, err)
		}
	}
	missingField := strings.Split(string(expRSA.PrivatePEM), "Coefficient:")[0]
	if _, err := ImportPrivateKey([]byte(missingField), ImportKeyOptions{}); !errors.Is(err, ErrPrivateKey) {
		t.Errorf("BIND RSA missing Coefficient = %v, want ErrPrivateKey", err)
	}

	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: intentionally weak RSA key to test rejection
	must(t, err)
	defer clearRSAKey(weakRSA)
	weakRSA.Precompute()
	weakBIND, err := marshalBINDPrivate(AlgRSASHA256, weakRSA)
	must(t, err)
	if _, err := ImportPrivateKey(weakBIND, ImportKeyOptions{}); !errors.Is(err, ErrWeakKeySize) {
		t.Errorf("weak 1024-bit BIND RSA = %v, want ErrWeakKeySize", err)
	}

	// Malformed BIND syntax cases.
	for name, badBIND := range map[string]string{
		"empty":              "",
		"whitespace":         "   \n\t  ",
		"unknown-format":     "not a key at all",
		"wrong-version-v1.2": "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: " + b64Secret + "\n",
		"duplicate-format":   "Private-key-format: v1.3\nPrivate-key-format: v1.3\nAlgorithm: 13\nPrivateKey: " + b64Secret + "\n",
		"duplicate-alg":      "Private-key-format: v1.3\nAlgorithm: 13\nAlgorithm: 13\nPrivateKey: " + b64Secret + "\n",
		"duplicate-field":    "Private-key-format: v1.3\nAlgorithm: 13\nPrivateKey: " + b64Secret + "\nPrivateKey: " + b64Secret + "\n",
		"missing-colon":      "Private-key-format: v1.3\nAlgorithm 13\n",
		"unknown-field":      "Private-key-format: v1.3\nAlgorithm: 13\nBogusField: abc\n",
		"alg-mnemonic-wrong": "Private-key-format: v1.3\nAlgorithm: 13 (RSASHA256)\nPrivateKey: " + b64Secret + "\n",
		"alg-bad-parens":     "Private-key-format: v1.3\nAlgorithm: 13 ECDSAP256SHA256\nPrivateKey: " + b64Secret + "\n",
		"invalid-base64":     "Private-key-format: v1.3\nAlgorithm: 13\nPrivateKey: !!!not-base64!!!\n",
		"wrong-len-p256":     "Private-key-format: v1.3\nAlgorithm: 13\nPrivateKey: AAAA\n",
		"wrong-len-p384":     "Private-key-format: v1.3\nAlgorithm: 14\nPrivateKey: " + b64Secret + "\n",
		"wrong-len-ed25519":  "Private-key-format: v1.3\nAlgorithm: 15\nPrivateKey: AAAA\n",
		"wrong-len-ed448":    "Private-key-format: v1.3\nAlgorithm: 16\nPrivateKey: " + b64Secret + "\n",
		"missing-algorithm":  "Private-key-format: v1.3\nPrivateKey: " + b64Secret + "\n",
	} {
		if _, err := ImportPrivateKey([]byte(badBIND), ImportKeyOptions{}); err == nil {
			t.Errorf("ImportPrivateKey(%s) succeeded, want error", name)
		}
	}

	// opts.Algorithm mismatch with BIND Algorithm.
	if _, err := ImportPrivateKey(exp.PrivatePEM, ImportKeyOptions{Algorithm: AlgED25519}); !errors.Is(err, ErrAlgorithmMismatch) {
		t.Errorf("BIND opts.Algorithm mismatch = %v, want ErrAlgorithmMismatch", err)
	}
}

func TestExportErrorCasesAndMemoryHygiene(t *testing.T) {
	origin := mustName(t, "example.com")

	// Nil and zero PrivateKey.
	if _, err := ExportPrivateKey(nil, origin, ExportPKCS8PEM, nil); !errors.Is(err, ErrPrivateKey) {
		t.Fatalf("ExportPrivateKey(nil) = %v, want ErrPrivateKey", err)
	}
	if _, err := ExportPrivateKey(&PrivateKey{}, origin, ExportPKCS8PEM, nil); !errors.Is(err, ErrPrivateKey) {
		t.Fatalf("ExportPrivateKey(zero) = %v, want ErrPrivateKey", err)
	}

	// Unsupported export format.
	k := testKey(t, 1)
	if _, err := ExportPrivateKey(k, origin, ExportFormat("jwk"), nil); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("ExportPrivateKey(jwk) = %v, want ErrUnsupportedFormat", err)
	}

	// ExportedKey.Clear zeroes underlying backing slices and is idempotent / nil-safe.
	var nilExp *ExportedKey
	nilExp.Clear()

	exp, err := ExportPrivateKey(k, origin, ExportBINDPrivate, nil)
	must(t, err)
	privBacking := exp.PrivatePEM
	pubBacking := exp.PublicPEM

	// ExportedKey String/GoString must not expose PrivatePEM.
	formatted := fmt.Sprintf("%v %s %#v", exp, exp, exp)
	secretB64 := base64.StdEncoding.EncodeToString(k.Secret())
	if strings.Contains(formatted, secretB64[:16]) {
		t.Fatalf("ExportedKey fmt leaked private key: %q", formatted)
	}

	exp.Clear()
	if exp.PrivatePEM != nil || exp.PublicPEM != nil {
		t.Fatal("ExportedKey slices not nil after Clear()")
	}
	if !isAllZero(privBacking) || !isAllZero(pubBacking) {
		t.Fatal("ExportedKey backing arrays not zeroed after Clear()")
	}
	exp.Clear() // idempotent

	// Exporting a cleared PrivateKey must fail for every algorithm (including Ed25519/Ed448).
	for _, alg := range []uint8{AlgECDSAP256SHA256, AlgECDSAP384SHA384, AlgED25519, AlgED448, AlgRSASHA256, AlgRSASHA512} {
		bits := 0
		if IsRSA(alg) {
			bits = 2048
		}
		gk, err := GenerateKeyWithAlgorithm(alg, bits)
		must(t, err)
		gk.Clear()
		if _, err := ExportPrivateKey(gk, origin, ExportPKCS8PEM, nil); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("ExportPrivateKey on cleared alg %d = %v, want ErrPrivateKey", alg, err)
		}
	}

	// Also verify an all-zero Ed25519 seed key fails export after Clear() (edge case).
	zeroEd, err := newEd25519Key(make([]byte, ed25519.SeedSize))
	must(t, err)
	zeroEd.Clear()
	if _, err := ExportPrivateKey(zeroEd, origin, ExportPKCS8PEM, nil); !errors.Is(err, ErrPrivateKey) {
		t.Fatalf("ExportPrivateKey on cleared all-zero Ed25519 = %v, want ErrPrivateKey", err)
	}
	zeroEd448, err := newEd448Key(make([]byte, ed448.SeedSize))
	must(t, err)
	zeroEd448.Clear()
	if _, err := ExportPrivateKey(zeroEd448, origin, ExportPKCS8PEM, nil); !errors.Is(err, ErrPrivateKey) {
		t.Fatalf("ExportPrivateKey on cleared all-zero Ed448 = %v, want ErrPrivateKey", err)
	}

	// Passphrase and secrets must never appear in error messages.
	secretPass := []byte("my-unique-passphrase-987654321")
	encPEM, err := encryptPKCS8PEMWithIter([]byte{0x30, 0x00}, secretPass, 100)
	must(t, err)
	wrongPass := []byte("wrong-unique-passphrase-111222333")
	_, err = ImportPrivateKey(encPEM, ImportKeyOptions{Passphrase: wrongPass})
	if err == nil {
		t.Fatal("expected error with wrong passphrase")
	}
	if strings.Contains(err.Error(), string(wrongPass)) || strings.Contains(err.Error(), string(secretPass)) {
		t.Fatalf("error leaked passphrase: %q", err.Error())
	}
}

func TestKeyCodecEdgeCoverage(t *testing.T) {
	// 1. Self-test must reject nil, signing failure, wrong signature length, and bad signature for every algorithm.
	if err := selfTestPrivateKey(nil); !errors.Is(err, ErrPrivateKey) {
		t.Fatalf("selfTestPrivateKey(nil) = %v, want ErrPrivateKey", err)
	}
	for _, alg := range []uint8{AlgRSASHA256, AlgRSASHA512, AlgECDSAP256SHA256, AlgECDSAP384SHA384, AlgED25519, AlgED448} {
		bits := 0
		if IsRSA(alg) {
			bits = 2048
		}
		k, err := GenerateKeyWithAlgorithm(alg, bits)
		must(t, err)
		pub := k.Public()
		k.Clear()

		// Signing error.
		brokenSign := &PrivateKey{public: pub, sign: func([]byte) ([]byte, error) { return nil, errors.New("boom") }}
		if err := selfTestPrivateKey(brokenSign); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("selfTest sign err alg %d = %v", alg, err)
		}
		// Short signature.
		shortSig := &PrivateKey{public: pub, sign: func([]byte) ([]byte, error) { return []byte{1, 2, 3}, nil }}
		if err := selfTestPrivateKey(shortSig); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("selfTest short sig alg %d = %v", alg, err)
		}
		// Wrong signature of valid length.
		badSig := &PrivateKey{public: pub, sign: func([]byte) ([]byte, error) { return make([]byte, pub.SignatureBytes()), nil }}
		if err := selfTestPrivateKey(badSig); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("selfTest bad sig alg %d = %v", alg, err)
		}
	}
	if err := selfTestPrivateKey(&PrivateKey{public: PublicKey{algorithm: 99}, sign: func([]byte) ([]byte, error) { return []byte{1}, nil }}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("selfTest unknown alg = %v, want ErrUnsupportedAlgorithm", err)
	}

	// 2. Ed25519 and Ed448 PEM algorithm mismatch checks.
	for _, tc := range []struct {
		alg   uint8
		wrong uint8
	}{
		{AlgED25519, AlgED448},
		{AlgED448, AlgED25519},
	} {
		k, err := GenerateKeyWithAlgorithm(tc.alg, 0)
		must(t, err)
		exp, err := ExportPrivateKey(k, mustName(t, "example.com"), ExportPKCS8PEM, nil)
		must(t, err)
		if _, err := ImportPrivateKey(exp.PrivatePEM, ImportKeyOptions{Algorithm: tc.wrong}); !errors.Is(err, ErrAlgorithmMismatch) {
			t.Errorf("PEM alg %d with opts.Algorithm=%d -> %v, want ErrAlgorithmMismatch", tc.alg, tc.wrong, err)
		}
		exp.Clear()
		k.Clear()
	}

	// 3. Ed448 PKCS#8 malformed v1/v2 variants (version 2, v0 with [1] pubkey, duplicate [0], unknown tag [2]).
	pub448, priv448, err := ed448.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(priv448)
	inner448, err := asn1.Marshal(priv448.Seed())
	must(t, err)
	defer clear(inner448)

	type v2Test struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
		Extra1     asn1.RawValue `asn1:"optional"`
		Extra2     asn1.RawValue `asn1:"optional"`
	}
	for name, spec := range map[string]v2Test{
		"bad-version-2": {Version: 2, Algo: pkix.AlgorithmIdentifier{Algorithm: oidEd448}, PrivateKey: inner448},
		"v0-with-pub": {
			Version: 0, Algo: pkix.AlgorithmIdentifier{Algorithm: oidEd448}, PrivateKey: inner448,
			Extra1: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: append([]byte{0}, pub448...)},
		},
		"dup-attrs": {
			Version: 1, Algo: pkix.AlgorithmIdentifier{Algorithm: oidEd448}, PrivateKey: inner448,
			Extra1: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true},
			Extra2: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true},
		},
		"unknown-tag-2": {
			Version: 1, Algo: pkix.AlgorithmIdentifier{Algorithm: oidEd448}, PrivateKey: inner448,
			Extra1: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte{1}},
		},
	} {
		der, err := asn1.Marshal(spec)
		must(t, err)
		p := pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: der})
		if _, err := ParseAnyPrivateKeyPEM(p, nil); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("Ed448 %s = %v, want ErrPrivateKey", name, err)
		}
	}

	// 4. BIND algorithm parsing, Base64 whitespace, PublicKey edge rejections, and clearCryptoPrivateKey pointer forms.
	if alg, err := parseBINDAlgorithm("ED25519"); err != nil || alg != AlgED25519 {
		t.Fatalf("parseBINDAlgorithm(ED25519) = %d, %v", alg, err)
	}
	for _, bad := range []string{"", "13 ()", "999"} {
		if _, err := parseBINDAlgorithm(bad); err == nil {
			t.Errorf("parseBINDAlgorithm(%q) succeeded, want error", bad)
		}
	}
	if dec, err := decodeBINDBase64([]byte(" AA BB \t ")); err != nil || len(dec) != 3 {
		t.Fatalf("decodeBINDBase64 whitespace = %x, %v", dec, err)
	}
	if _, err := decodeBINDBase64([]byte("   \t  ")); err == nil {
		t.Error("decodeBINDBase64 empty succeeded, want error")
	}
	for _, badPub := range []string{
		".. IN DNSKEY 257 3 13 AAAA",
		"example.com. IN IN DNSKEY 257 3 13 AAAA",
		"example.com. 3600 3600 DNSKEY 257 3 13 AAAA",
		"example.com. IN DNSKEY",
	} {
		if _, err := parseExpectedPublicKey([]byte(badPub), dns.Name{}); !errors.Is(err, ErrPublicKey) {
			t.Errorf("parseExpectedPublicKey(%q) = %v, want ErrPublicKey", badPub, err)
		}
	}

	// 5. clearCryptoPrivateKey pointer forms and unpadPKCS7ConstantTime / isSingleASN1Sequence edge cases.
	_, ed25519Val, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	clearCryptoPrivateKey(&ed25519Val)
	if !isAllZero(ed25519Val) {
		t.Fatal("clearCryptoPrivateKey(*ed25519.PrivateKey) did not zero")
	}
	_, ed448Val, err := ed448.GenerateKey(rand.Reader)
	must(t, err)
	clearCryptoPrivateKey(&ed448Val)
	if !isAllZero(ed448Val) {
		t.Fatal("clearCryptoPrivateKey(*ed448.PrivateKey) did not zero")
	}
	if _, ok := unpadPKCS7ConstantTime(nil, 16); ok {
		t.Error("unpadPKCS7ConstantTime(nil) succeeded")
	}
	if _, ok := unpadPKCS7ConstantTime(make([]byte, 16), 16); ok {
		t.Error("unpadPKCS7ConstantTime(pad=0) succeeded")
	}
	if _, ok := unpadPKCS7ConstantTime([]byte{1}, 0); ok {
		t.Error("unpadPKCS7ConstantTime(blockSize=0) succeeded")
	}
	if _, ok := unpadPKCS7ConstantTime([]byte{1}, -1); ok {
		t.Error("unpadPKCS7ConstantTime(blockSize=-1) succeeded")
	}
	if _, ok := unpadPKCS7ConstantTime([]byte{1}, 256); ok {
		t.Error("unpadPKCS7ConstantTime(blockSize=256) succeeded")
	}
	if isSingleASN1Sequence(nil) {
		t.Error("isSingleASN1Sequence(nil) = true")
	}
}

func TestEncryptPKCS8PEMASN1Parameters(t *testing.T) {
	k := testKey(t, 1)
	expPlain, err := ExportPrivateKey(k, mustName(t, "example.com"), ExportPKCS8PEM, nil)
	must(t, err)
	defer expPlain.Clear()
	plainBlk, _ := pem.Decode(expPlain.PrivatePEM)
	plainDER := bytes.Clone(plainBlk.Bytes)
	defer clear(plainDER)

	pass := []byte("asn1-parameter-verification")
	encPEM, err := EncryptPKCS8PEM(plainDER, pass)
	must(t, err)

	blk, rest := pem.Decode(encPEM)
	if blk == nil || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("unexpected PEM structure")
	}
	if blk.Type != pemTypeEncryptedPrivateKey || len(blk.Headers) != 0 {
		t.Fatalf("unexpected PEM block: type=%q headers=%v", blk.Type, blk.Headers)
	}

	var encInfo encryptedPrivateKeyInfo
	rem, err := asn1.Unmarshal(blk.Bytes, &encInfo)
	must(t, err)
	if len(rem) != 0 || !encInfo.Algo.Algorithm.Equal(oidPBES2) {
		t.Fatalf("expected PBES2 OID, got %v (rem=%d)", encInfo.Algo.Algorithm, len(rem))
	}

	var pbes2 pbes2Params
	rem, err = asn1.Unmarshal(encInfo.Algo.Parameters.FullBytes, &pbes2)
	must(t, err)
	if len(rem) != 0 {
		t.Fatalf("trailing PBES2 bytes: %d", len(rem))
	}
	if !pbes2.KDF.Algorithm.Equal(oidPBKDF2) {
		t.Fatalf("KDF OID = %v, want PBKDF2", pbes2.KDF.Algorithm)
	}
	if !pbes2.EncScheme.Algorithm.Equal(oidAES256GCM) {
		t.Fatalf("cipher OID = %v, want AES-256-GCM (%v)", pbes2.EncScheme.Algorithm, oidAES256GCM)
	}

	type pbkdf2Inspect struct {
		Salt           []byte
		IterationCount int
		PRF            pkix.AlgorithmIdentifier
	}
	var kp pbkdf2Inspect
	rem, err = asn1.Unmarshal(pbes2.KDF.Parameters.FullBytes, &kp)
	must(t, err)
	if len(rem) != 0 {
		t.Fatalf("trailing PBKDF2 bytes: %d", len(rem))
	}
	if len(kp.Salt) != 16 {
		t.Fatalf("len(salt) = %d, want 16", len(kp.Salt))
	}
	if kp.IterationCount != 210_000 {
		t.Fatalf("IterationCount = %d, want 210000", kp.IterationCount)
	}
	if !kp.PRF.Algorithm.Equal(oidHMACWithSHA256) || !bytes.Equal(kp.PRF.Parameters.FullBytes, asn1.NullBytes) {
		t.Fatalf("PRF = %v (params=%x), want hmacWithSHA256 + NULL", kp.PRF.Algorithm, kp.PRF.Parameters.FullBytes)
	}

	var gp gcmParameters
	rem, err = asn1.Unmarshal(pbes2.EncScheme.Parameters.FullBytes, &gp)
	must(t, err)
	if len(rem) != 0 {
		t.Fatalf("trailing GCMParameters bytes: %d", len(rem))
	}
	if len(gp.Nonce) != 12 {
		t.Fatalf("len(nonce) = %d, want 12", len(gp.Nonce))
	}
	if gp.ICVLen != 16 {
		t.Fatalf("ICVLen = %d, want 16", gp.ICVLen)
	}

	// Decrypt and verify exact DER round-trip.
	decDER, err := DecryptPKCS8PEM(encPEM, pass)
	must(t, err)
	defer clear(decDER)
	if !bytes.Equal(decDER, plainDER) {
		t.Fatal("decrypted DER does not match original")
	}
}

func TestImportPublicKeyZoneValidation(t *testing.T) {
	origin := mustName(t, "example.com")
	k, err := GenerateKeyWithAlgorithm(AlgECDSAP256SHA256, 0)
	must(t, err)
	defer k.Clear()

	exp, err := ExportPrivateKey(k, origin, ExportBINDPrivate, nil)
	must(t, err)
	defer exp.Clear()

	wirePub := k.Public().AppendData(nil)
	rdataText := string(dns.AppendData(nil, dns.TypeDNSKEY, wirePub))

	// Matching zone (exact lowercase, uppercase case-insensitive, "@", bare RDATA, wire) must succeed.
	for name, pub := range map[string][]byte{
		"exact":      exp.PublicPEM,
		"mixed-case": []byte("ExAmPlE.CoM. IN DNSKEY " + rdataText + "\n"),
		"at-owner":   []byte("@ IN DNSKEY " + rdataText + "\n"),
		"bare-rdata": []byte(rdataText),
		"wire":       wirePub,
	} {
		imp, err := ImportPrivateKey(exp.PrivatePEM, ImportKeyOptions{
			PublicKey: pub,
			Zone:      origin,
		})
		if err != nil {
			t.Fatalf("matching zone case %s failed: %v", name, err)
		}
		imp.Clear()
	}

	// Divergent owner names must fail with ErrPublicKeyZoneMismatch.
	for name, pub := range map[string][]byte{
		"other-domain": []byte("other.com. IN DNSKEY " + rdataText + "\n"),
		"subdomain":    []byte("sub.example.com. IN DNSKEY " + rdataText + "\n"),
		"root-owner":   []byte(". IN DNSKEY " + rdataText + "\n"),
	} {
		if _, err := ImportPrivateKey(exp.PrivatePEM, ImportKeyOptions{
			PublicKey: pub,
			Zone:      origin,
		}); !errors.Is(err, ErrPublicKeyZoneMismatch) {
			t.Errorf("divergent zone case %s = %v, want ErrPublicKeyZoneMismatch", name, err)
		}
	}
}

func TestOversizedRSAComponentsRejectedFast(t *testing.T) {
	baseKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	defer clearRSAKey(baseKey)
	baseKey.Precompute()

	// 64 KiB positive big-endian integer (MSB set so magnitude is 65536 bytes).
	huge64K := bytes.Repeat([]byte{0x81}, 65536)
	hugeBig := new(big.Int).SetBytes(huge64K)

	// 1. Valid 6-field PKCS#1 (without CRT) and PKCS#8 (without CRT) must still import cleanly.
	type pkcs1NoCRT struct {
		Version int
		N       *big.Int
		E       int
		D       *big.Int
		P       *big.Int
		Q       *big.Int
	}
	noCRTDER, err := asn1.Marshal(pkcs1NoCRT{
		Version: 0,
		N:       baseKey.N,
		E:       baseKey.E,
		D:       baseKey.D,
		P:       baseKey.Primes[0],
		Q:       baseKey.Primes[1],
	})
	must(t, err)
	noCRTPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeRSAPrivateKey, Bytes: noCRTDER})
	gotNoCRT, err := ImportPrivateKey(noCRTPEM, ImportKeyOptions{Algorithm: AlgRSASHA256})
	must(t, err)
	gotNoCRT.Clear()

	wrapRSAInPKCS8 := func(pkcs1DER []byte) []byte {
		p8DER, err := asn1.Marshal(pkcs8PrivateKeyMarshal{
			Version:    0,
			Algo:       pkix.AlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue},
			PrivateKey: pkcs1DER,
		})
		must(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: p8DER})
	}
	gotNoCRTP8, err := ImportPrivateKey(wrapRSAInPKCS8(noCRTDER), ImportKeyOptions{Algorithm: AlgRSASHA256})
	must(t, err)
	gotNoCRTP8.Clear()

	// 2. Oversized 64 KiB Prime1 / PrivateExponent in PKCS#1 & PKCS#8 (with and without CRT) must be rejected fast.
	type pkcs1WithCRT struct {
		Version int
		N       *big.Int
		E       int
		D       *big.Int
		P       *big.Int
		Q       *big.Int
		Dp      *big.Int
		Dq      *big.Int
		Qinv    *big.Int
	}
	type pkcs1MultiPrime struct {
		Version int
		N       *big.Int
		E       int
		D       *big.Int
		P       *big.Int
		Q       *big.Int
		Dp      *big.Int
		Dq      *big.Int
		Qinv    *big.Int
		Extra   asn1.RawValue
	}

	makeWithCRT := func(n, d, p, q, dp, dq, qinv *big.Int) []byte {
		b, err := asn1.Marshal(pkcs1WithCRT{0, n, baseKey.E, d, p, q, dp, dq, qinv})
		must(t, err)
		return b
	}
	makeNoCRT := func(n, d, p, q *big.Int) []byte {
		b, err := asn1.Marshal(pkcs1NoCRT{0, n, baseKey.E, d, p, q})
		must(t, err)
		return b
	}
	extraPrimes, err := asn1.Marshal([]struct{ R, D, T *big.Int }{{big.NewInt(3), big.NewInt(1), big.NewInt(1)}})
	must(t, err)
	multiDER, err := asn1.Marshal(pkcs1MultiPrime{
		Version: 0,
		N:       baseKey.N,
		E:       baseKey.E,
		D:       baseKey.D,
		P:       baseKey.Primes[0],
		Q:       baseKey.Primes[1],
		Dp:      baseKey.Precomputed.Dp,
		Dq:      baseKey.Precomputed.Dq,
		Qinv:    baseKey.Precomputed.Qinv,
		Extra:   asn1.RawValue{FullBytes: extraPrimes},
	})
	must(t, err)
	overN := new(big.Int).Add(baseKey.N, big.NewInt(1))
	overP := new(big.Int).Add(baseKey.Primes[0], big.NewInt(1))

	maliciousDERs := map[string][]byte{
		"huge-Prime1-with-CRT":          makeWithCRT(baseKey.N, baseKey.D, hugeBig, baseKey.Primes[1], baseKey.Precomputed.Dp, baseKey.Precomputed.Dq, baseKey.Precomputed.Qinv),
		"huge-PrivateExponent-with-CRT": makeWithCRT(baseKey.N, hugeBig, baseKey.Primes[0], baseKey.Primes[1], baseKey.Precomputed.Dp, baseKey.Precomputed.Dq, baseKey.Precomputed.Qinv),
		"huge-Prime1-no-CRT":            makeNoCRT(baseKey.N, baseKey.D, hugeBig, baseKey.Primes[1]),
		"huge-PrivateExponent-no-CRT":   makeNoCRT(baseKey.N, hugeBig, baseKey.Primes[0], baseKey.Primes[1]),
		"huge-Modulus":                  makeWithCRT(hugeBig, baseKey.D, baseKey.Primes[0], baseKey.Primes[1], baseKey.Precomputed.Dp, baseKey.Precomputed.Dq, baseKey.Precomputed.Qinv),
		"huge-Dp":                       makeWithCRT(baseKey.N, baseKey.D, baseKey.Primes[0], baseKey.Primes[1], hugeBig, baseKey.Precomputed.Dq, baseKey.Precomputed.Qinv),
		"p-ge-n":                        makeWithCRT(baseKey.N, baseKey.D, overN, baseKey.Primes[1], baseKey.Precomputed.Dp, baseKey.Precomputed.Dq, baseKey.Precomputed.Qinv),
		"dp-ge-p":                       makeWithCRT(baseKey.N, baseKey.D, baseKey.Primes[0], baseKey.Primes[1], overP, baseKey.Precomputed.Dq, baseKey.Precomputed.Qinv),
		"extra-multiprime":              multiDER,
	}

	for name, der := range maliciousDERs {
		for _, kind := range []string{"PKCS1", "PKCS8"} {
			var pemData []byte
			if kind == "PKCS1" {
				pemData = pem.EncodeToMemory(&pem.Block{Type: pemTypeRSAPrivateKey, Bytes: der})
			} else {
				pemData = wrapRSAInPKCS8(der)
			}
			start := time.Now()
			_, err := ImportPrivateKey(pemData, ImportKeyOptions{Algorithm: AlgRSASHA256})
			elapsed := time.Since(start)
			if err == nil {
				t.Errorf("%s %s succeeded, want error", kind, name)
			}
			if elapsed > 200*time.Millisecond {
				t.Errorf("%s %s took %v, expected instant rejection", kind, name, elapsed)
			}
		}
	}

	// 3. Oversized 64 KiB fields and out-of-range components in BIND v1.3 must be rejected instantaneously.
	expRSA, err := ExportPrivateKey(mustImportRSA(t, baseKey), mustName(t, "example.com"), ExportBINDPrivate, nil)
	must(t, err)
	defer expRSA.Clear()
	hugeB64 := base64.StdEncoding.EncodeToString(huge64K)
	overNB64 := base64.StdEncoding.EncodeToString(overN.Bytes())
	overPB64 := base64.StdEncoding.EncodeToString(overP.Bytes())

	replaceBINDField := func(field, val string) []byte {
		lines := strings.Split(string(expRSA.PrivatePEM), "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, field+": ") {
				lines[i] = field + ": " + val
			}
		}
		return []byte(strings.Join(lines, "\n"))
	}

	for name, bindData := range map[string][]byte{
		"huge-Prime1":          replaceBINDField("Prime1", hugeB64),
		"huge-PrivateExponent": replaceBINDField("PrivateExponent", hugeB64),
		"huge-Modulus":         replaceBINDField("Modulus", hugeB64),
		"huge-PublicExponent":  replaceBINDField("PublicExponent", hugeB64),
		"huge-Exponent1":       replaceBINDField("Exponent1", hugeB64),
		"huge-Coefficient":     replaceBINDField("Coefficient", hugeB64),
		"p-ge-n":               replaceBINDField("Prime1", overNB64),
		"d-ge-n":               replaceBINDField("PrivateExponent", overNB64),
		"dp-ge-p":              replaceBINDField("Exponent1", overPB64),
		"qinv-ge-p":            replaceBINDField("Coefficient", overPB64),
	} {
		start := time.Now()
		_, err := ImportPrivateKey(bindData, ImportKeyOptions{})
		elapsed := time.Since(start)
		if err == nil {
			t.Errorf("BIND %s succeeded, want error", name)
		}
		if elapsed > 200*time.Millisecond {
			t.Errorf("BIND %s took %v, expected instant rejection", name, elapsed)
		}
	}
}

func mustImportRSA(t *testing.T, k *rsa.PrivateKey) *PrivateKey {
	t.Helper()
	der := x509.MarshalPKCS1PrivateKey(k)
	defer clear(der)
	pk, err := ParsePrivateKeyWithAlgorithm(AlgRSASHA256, der)
	must(t, err)
	t.Cleanup(pk.Clear)
	return pk
}

// fuzzSeeds holds deterministic pre-computed seeds initialized once so repeated
// executions under scripts/check-fuzz.sh do not regenerate RSA keys or leak memory.
var (
	fuzzSeedsOnce sync.Once
	fuzzSeeds     []struct {
		input []byte
		alg   uint8
		pass  []byte
		pub   []byte
	}
)

func initFuzzSeeds() {
	fuzzSeedsOnce.Do(func() {
		origin, _ := dns.ParseName("example.com")
		pass := []byte("fuzz-passphrase-12345")

		// Deterministic ECDSA P-256, P-384, Ed25519, Ed448 keys.
		p256Raw := bytes.Repeat([]byte{0x42}, 32)
		p384Raw := bytes.Repeat([]byte{0x43}, 48)
		ed25519Raw := bytes.Repeat([]byte{0x44}, ed25519.SeedSize)
		ed448Raw := bytes.Repeat([]byte{0x45}, ed448.SeedSize)

		addKey := func(k *PrivateKey) {
			if k == nil {
				return
			}
			defer k.Clear()
			if exp, err := ExportPrivateKey(k, origin, ExportPKCS8PEM, nil); err == nil {
				fuzzSeeds = append(fuzzSeeds, struct {
					input []byte
					alg   uint8
					pass  []byte
					pub   []byte
				}{bytes.Clone(exp.PrivatePEM), 0, nil, nil})

				// Also seed fast PBES2 AES-256-GCM encrypted PEM (16 iterations).
				if blk, _ := pem.Decode(exp.PrivatePEM); blk != nil {
					if enc, err := encryptPKCS8PEMWithIter(blk.Bytes, pass, 16); err == nil {
						fuzzSeeds = append(fuzzSeeds, struct {
							input []byte
							alg   uint8
							pass  []byte
							pub   []byte
						}{enc, 0, bytes.Clone(pass), nil})
					}
					clear(blk.Bytes)
				}
				exp.Clear()
			}
			if exp, err := ExportPrivateKey(k, origin, ExportBINDPrivate, nil); err == nil {
				fuzzSeeds = append(fuzzSeeds, struct {
					input []byte
					alg   uint8
					pass  []byte
					pub   []byte
				}{bytes.Clone(exp.PrivatePEM), 0, nil, bytes.Clone(exp.PublicPEM)})
				exp.Clear()
			}
		}

		if k, err := ParsePrivateKeyWithAlgorithm(AlgECDSAP256SHA256, p256Raw); err == nil {
			addKey(k)
		}
		if k, err := ParsePrivateKeyWithAlgorithm(AlgECDSAP384SHA384, p384Raw); err == nil {
			addKey(k)
		}
		if k, err := ParsePrivateKeyWithAlgorithm(AlgED25519, ed25519Raw); err == nil {
			addKey(k)
		}
		if k, err := ParsePrivateKeyWithAlgorithm(AlgED448, ed448Raw); err == nil {
			addKey(k)
		}
		// Seed SEC1 EC PRIVATE KEY.
		if ecKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), p256Raw); err == nil {
			if der, err := x509.MarshalECPrivateKey(ecKey); err == nil {
				fuzzSeeds = append(fuzzSeeds, struct {
					input []byte
					alg   uint8
					pass  []byte
					pub   []byte
				}{pem.EncodeToMemory(&pem.Block{Type: pemTypeECPrivateKey, Bytes: der}), AlgECDSAP256SHA256, nil, nil})
				clear(der)
			}
		}
		// Seed one RSA-2048 BIND + PKCS#1 pair (computed once per process).
		if k, err := GenerateKeyWithAlgorithm(AlgRSASHA256, 2048); err == nil {
			if exp, err := ExportPrivateKey(k, origin, ExportBINDPrivate, nil); err == nil {
				fuzzSeeds = append(fuzzSeeds, struct {
					input []byte
					alg   uint8
					pass  []byte
					pub   []byte
				}{bytes.Clone(exp.PrivatePEM), AlgRSASHA256, nil, bytes.Clone(exp.PublicPEM)})
				exp.Clear()
			}
			sec := k.Secret()
			fuzzSeeds = append(fuzzSeeds, struct {
				input []byte
				alg   uint8
				pass  []byte
				pub   []byte
			}{pem.EncodeToMemory(&pem.Block{Type: pemTypeRSAPrivateKey, Bytes: sec}), AlgRSASHA256, nil, nil})
			clear(sec)
			k.Clear()
		}
		// Seed malformed/obsolete inputs.
		fuzzSeeds = append(fuzzSeeds,
			struct {
				input []byte
				alg   uint8
				pass  []byte
				pub   []byte
			}{[]byte("Private-key-format: v1.3\nAlgorithm: 5 (RSASHA1)\nPrivateKey: AAAA\n"), 0, nil, nil},
			struct {
				input []byte
				alg   uint8
				pass  []byte
				pub   []byte
			}{[]byte("not a key"), 13, []byte("passphrase"), []byte("257 3 13 AAAA")},
		)
	})
}

// FuzzImportPrivateKey fuzzes PEM (PKCS#8, PBES2 encrypted PKCS#8, SEC1, PKCS#1),
// BIND v1.3 private key parsing, and DNSKEY public key parsing with a safe PBKDF2
// iteration cap (1024) to prevent CPU stalls under continuous fuzzing.
func FuzzImportPrivateKey(f *testing.F) {
	initFuzzSeeds()
	for _, s := range fuzzSeeds {
		f.Add(s.input, s.alg, s.pass, s.pub)
	}
	f.Fuzz(func(t *testing.T, data []byte, alg uint8, pass []byte, pub []byte) {
		beforeData := bytes.Clone(data)
		beforePass := bytes.Clone(pass)
		beforePub := bytes.Clone(pub)

		k, err := importPrivateKeyWithMaxIter(data, ImportKeyOptions{
			Algorithm:  alg,
			Passphrase: pass,
			PublicKey:  pub,
		}, 1024)
		if err == nil {
			defer k.Clear()
			if !SupportedAlgorithm(k.Public().Algorithm()) {
				t.Fatalf("imported unsupported algorithm %d", k.Public().Algorithm())
			}
			dnskeyWire := k.Public().AppendData(nil)
			if err := dns.ValidateData(dns.TypeDNSKEY, dnskeyWire); err != nil {
				t.Fatalf("invalid DNSKEY wire: %v", err)
			}
			if parsed, err := ParsePublicKey(dnskeyWire); err != nil || parsed != k.Public() {
				t.Fatalf("ParsePublicKey round-trip failed: %v", err)
			}
			if err := dns.ValidateData(dns.TypeDS, k.Public().DS(dns.Name{})); err != nil {
				t.Fatalf("invalid DS SHA-256: %v", err)
			}
			if err := dns.ValidateData(dns.TypeDS, k.Public().DS384(dns.Name{})); err != nil {
				t.Fatalf("invalid DS SHA-384: %v", err)
			}
		} else if len(pass) >= 8 && strings.Contains(err.Error(), string(pass)) {
			t.Fatal("error leaked passphrase")
		}

		// Also exercise PBES2 decryption directly under the same iteration cap.
		if der, err := decryptPKCS8PEMWithLimit(data, pass, 1024); err == nil {
			clear(der)
		}

		if !bytes.Equal(beforeData, data) || !bytes.Equal(beforePass, pass) || !bytes.Equal(beforePub, pub) {
			t.Fatal("input slice was mutated")
		}
	})
}
