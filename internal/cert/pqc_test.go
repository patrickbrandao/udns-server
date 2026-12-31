package cert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

func TestAlgorithmCatalogAndHelpers(t *testing.T) {
	algs := ListAlgorithms()
	// 3 ML-DSA + 12 SLH-DSA + 18 Composite + 3 ML-KEM + 1 X-Wing + 5 RSA + 7 ECDSA + 2 EdDSA + 2 XDH = 53
	if len(algs) != 53 {
		t.Fatalf("ListAlgorithms() len = %d, want 53", len(algs))
	}
	seen := map[AsymmetricAlgorithm]bool{}
	for _, info := range algs {
		if seen[info.Algorithm] {
			t.Errorf("duplicate algorithm %q", info.Algorithm)
		}
		seen[info.Algorithm] = true
		got, ok := LookupAlgorithm(info.Algorithm)
		if !ok || got.Algorithm != info.Algorithm {
			t.Errorf("LookupAlgorithm(%q) failed", info.Algorithm)
		}
	}

	// Alias normalization.
	if got, err := NormalizeAlgorithmName("RSA"); err != nil || got != AlgRSA4096 {
		t.Errorf("NormalizeAlgorithmName(RSA) = %q, %v; want %q", got, err, AlgRSA4096)
	}
	if got, err := NormalizeAlgorithmName("brainpoolP256r1"); err != nil || got != AlgBrainpoolP256r1 {
		t.Errorf("NormalizeAlgorithmName(brainpoolP256r1) = %q, %v; want %q", got, err, AlgBrainpoolP256r1)
	}
	if _, err := NormalizeAlgorithmName("unknown-alg"); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Errorf("NormalizeAlgorithmName(unknown-alg) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	// Auto resolution helpers.
	if got := ResolveAutoLeafAlgorithm(true); got != AlgMLDSA65 {
		t.Errorf("ResolveAutoLeafAlgorithm(true) = %q, want %q", got, AlgMLDSA65)
	}
	if got := ResolveAutoLeafAlgorithm(false); got != AlgECDSAP384 {
		t.Errorf("ResolveAutoLeafAlgorithm(false) = %q, want %q", got, AlgECDSAP384)
	}
	for in, want := range map[string]AsymmetricAlgorithm{
		"":          AlgECDSAP384,
		"ml-dsa-44": AlgMLDSA44,
		"ml-dsa-65": AlgMLDSA65,
		"ml-dsa-87": AlgMLDSA87,
		"pqc":       AlgMLDSA65,
	} {
		if got := ResolveAutoAccountAlgorithm(in); got != want {
			t.Errorf("ResolveAutoAccountAlgorithm(%q) = %q, want %q", in, got, want)
		}
	}

	// RSA-16384 generation is gated by AllowRSA16384Generate.
	if _, err := GenerateAsymmetricKey(AlgRSA16384, GenerateKeyOptions{}); !errors.Is(err, ErrRSA16384Disallowed) {
		t.Errorf("GenerateAsymmetricKey(rsa-16384) without flag = %v, want ErrRSA16384Disallowed", err)
	}
}

func TestBrainpoolCurveMathAndRoundTrip(t *testing.T) {
	for _, alg := range []AsymmetricAlgorithm{AlgBrainpoolP256r1, AlgBrainpoolP384r1, AlgBrainpoolP512r1} {
		t.Run(string(alg), func(t *testing.T) {
			c, ok := brainpoolCurveByAlg(alg)
			if !ok {
				t.Fatalf("missing curve %s", alg)
			}
			// Verify generator G is on curve.
			if !c.isOnCurve(c.gx, c.gy) {
				t.Fatalf("%s: generator G is not on curve", alg)
			}
			// Verify (N-1)*G + G == infinity (proves exact order N and point addition).
			nMinus1 := new(big.Int).Sub(c.n, big.NewInt(1))
			rx, ry := c.scalarBaseMult(nMinus1)
			if rx == nil || !c.isOnCurve(rx, ry) {
				t.Fatalf("%s: (N-1)*G not on curve", alg)
			}
			ix, iy := c.add(rx, ry, c.gx, c.gy)
			if ix != nil || iy != nil {
				t.Fatalf("%s: N*G != infinity (got %x, %x)", alg, ix, iy)
			}

			// Generate, sign+verify, export PKCS#8 and SEC1, re-import and verify SPKI match.
			key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatalf("GenerateAsymmetricKey(%s): %v", alg, err)
			}
			defer key.Clear()

			msg := []byte("brainpool-curve-self-test")
			sig, err := c.signASN1(key.brainpoolD, msg)
			if err != nil {
				t.Fatalf("signASN1: %v", err)
			}
			if !c.verifyASN1(key.brainpoolPub, msg, sig) {
				t.Fatalf("verifyASN1 failed")
			}
			if c.verifyASN1(key.brainpoolPub, []byte("tampered"), sig) {
				t.Fatalf("verifyASN1 accepted tampered message")
			}

			// PKCS#8 round-trip.
			pemBytes, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{})
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM: %v", err)
			}
			parsed, err := ParseAsymmetricPrivateKey(pemBytes, nil)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey PKCS#8: %v", err)
			}
			defer parsed.Clear()
			if parsed.Algorithm != alg || !PublicKeysMatch(parsed.SPKIDER(), key.SPKIDER()) {
				t.Fatalf("PKCS#8 round-trip mismatch for %s", alg)
			}

			// SEC1 ("EC PRIVATE KEY") round-trip.
			sec1DER, err := marshalBrainpoolSEC1(c, key.brainpoolD, key.brainpoolPub, true)
			if err != nil {
				t.Fatalf("marshalBrainpoolSEC1: %v", err)
			}
			sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
			parsedSEC1, err := ParseAsymmetricPrivateKey(sec1PEM, nil)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey SEC1: %v", err)
			}
			defer parsedSEC1.Clear()
			if parsedSEC1.Algorithm != alg || !PublicKeysMatch(parsedSEC1.SPKIDER(), key.SPKIDER()) {
				t.Fatalf("SEC1 round-trip mismatch for %s", alg)
			}
		})
	}
}

func TestMLDSAPQCFormatsAndBothValidation(t *testing.T) {
	pass := []byte("strong-export-passphrase-1234")
	for _, alg := range []AsymmetricAlgorithm{AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
		t.Run(string(alg), func(t *testing.T) {
			key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatalf("GenerateAsymmetricKey(%s): %v", alg, err)
			}
			defer key.Clear()

			// Verify Go 1.27 crypto/mldsa and circl produce bit-identical public keys from the same seed.
			circlPub, _, err := deriveMLDSAExpandedFromSeed(alg, key.mldsaSeed)
			if err != nil {
				t.Fatalf("deriveMLDSAExpandedFromSeed: %v", err)
			}
			if !bytes.Equal(circlPub, key.mldsaPubBytes) {
				t.Fatalf("Go crypto/mldsa and circl public key mismatch for %s", alg)
			}

			// 1. Default export = seed-only; must parse with Go 1.27 x509.ParsePKCS8PrivateKey!
			seedPEM, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{})
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM(seed): %v", err)
			}
			block, _ := pem.Decode(seedPEM)
			if block == nil || block.Type != "PRIVATE KEY" {
				t.Fatalf("expected PRIVATE KEY PEM")
			}
			if stdKey, err := x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
				t.Fatalf("Go 1.27 x509.ParsePKCS8PrivateKey rejected our seed-only %s key: %v", alg, err)
			} else if mlStd, ok := stdKey.(*mldsa.PrivateKey); !ok || !bytes.Equal(mlStd.PublicKey().Bytes(), key.mldsaPubBytes) {
				t.Fatalf("x509 parsed key mismatch for %s", alg)
			}

			// Round-trip seed.
			fromSeed, err := ParseAsymmetricPrivateKey(seedPEM, nil)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey(seed): %v", err)
			}
			defer fromSeed.Clear()
			if !PublicKeysMatch(fromSeed.SPKIDER(), key.SPKIDER()) {
				t.Fatal("seed SPKI mismatch")
			}

			// 2. Expanded-only export + import.
			expPEM, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{PQCFormat: PQCFormatExpanded})
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM(expanded): %v", err)
			}
			fromExp, err := ParseAsymmetricPrivateKey(expPEM, nil)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey(expanded): %v", err)
			}
			defer fromExp.Clear()
			if !PublicKeysMatch(fromExp.SPKIDER(), key.SPKIDER()) {
				t.Fatal("expanded SPKI mismatch")
			}
			// Expanded-only key cannot export seed or both, but can export expanded and sign!
			if _, err := MarshalPrivateKeyPEM(fromExp, ExportKeyOptions{PQCFormat: PQCFormatSeed}); !errors.Is(err, ErrPQCSeedMissing) {
				t.Errorf("expanded-only seed export err = %v, want ErrPQCSeedMissing", err)
			}
			if _, err := MarshalPrivateKeyPEM(fromExp, ExportKeyOptions{PQCFormat: PQCFormatBoth}); !errors.Is(err, ErrPQCSeedMissing) {
				t.Errorf("expanded-only both export err = %v, want ErrPQCSeedMissing", err)
			}
			if _, err := MarshalPrivateKeyPEM(fromExp, ExportKeyOptions{PQCFormat: PQCFormatExpanded}); err != nil {
				t.Errorf("expanded-only expanded export failed: %v", err)
			}
			msg := []byte("ml-dsa-expanded-signing-test")
			sig, err := fromExp.SignMessage(msg)
			if err != nil {
				t.Fatalf("fromExp.SignMessage: %v", err)
			}
			if err := mldsa.Verify(key.mldsaKey.PublicKey(), msg, sig, nil); err != nil {
				t.Fatalf("mldsa.Verify(expanded sig): %v", err)
			}

			// 3. Both export + import.
			bothPEM, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{PQCFormat: PQCFormatBoth})
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM(both): %v", err)
			}
			fromBoth, err := ParseAsymmetricPrivateKey(bothPEM, nil)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey(both): %v", err)
			}
			defer fromBoth.Clear()
			if !PublicKeysMatch(fromBoth.SPKIDER(), key.SPKIDER()) {
				t.Fatal("both SPKI mismatch")
			}

			// 4. Corrupted "both" (1 bit flipped in expandedKey) MUST be rejected!
			badExp := bytes.Clone(key.mldsaExpanded)
			badExp[len(badExp)-1] ^= 0x01
			badInner, _ := encodePQCChoice(key.mldsaSeed, badExp, PQCFormatBoth)
			badDER, _ := buildPKCS8DER(key.info.OID, badInner)
			badPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: badDER})
			if _, err := ParseAsymmetricPrivateKey(badPEM, nil); !errors.Is(err, ErrPQCSeedExpandedDiverg) {
				t.Errorf("corrupted both accepted or wrong err = %v, want ErrPQCSeedExpandedDiverg", err)
			}

			// 5. Encrypted PBES2 export + decrypt round-trip + short passphrase rejected.
			if _, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{Encrypted: true, Passphrase: []byte("short")}); err == nil {
				t.Error("expected error for short passphrase")
			}
			encPEM, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{Encrypted: true, Passphrase: pass})
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM(encrypted): %v", err)
			}
			if !bytes.Contains(encPEM, []byte("BEGIN ENCRYPTED PRIVATE KEY")) {
				t.Fatal("expected ENCRYPTED PRIVATE KEY PEM")
			}
			if _, err := ParseAsymmetricPrivateKey(encPEM, []byte("wrong-passphrase-1234")); err == nil {
				t.Error("expected decryption failure with wrong passphrase")
			}
			decKey, err := ParseAsymmetricPrivateKey(encPEM, pass)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey(encrypted): %v", err)
			}
			defer decKey.Clear()
			if !PublicKeysMatch(decKey.SPKIDER(), key.SPKIDER()) {
				t.Fatal("encrypted round-trip SPKI mismatch")
			}
		})
	}
}

func TestMLKEMAndXWingRoundTripAndBothValidation(t *testing.T) {
	for _, alg := range []AsymmetricAlgorithm{AlgMLKEM512, AlgMLKEM768, AlgMLKEM1024} {
		t.Run(string(alg), func(t *testing.T) {
			key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatalf("GenerateAsymmetricKey(%s): %v", alg, err)
			}
			defer key.Clear()

			for _, fmtOpt := range []PQCKeyFormat{PQCFormatSeed, PQCFormatExpanded, PQCFormatBoth} {
				pemBytes, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{PQCFormat: fmtOpt})
				if err != nil {
					t.Fatalf("MarshalPrivateKeyPEM(%s): %v", fmtOpt, err)
				}
				parsed, err := ParseAsymmetricPrivateKey(pemBytes, nil)
				if err != nil {
					t.Fatalf("ParseAsymmetricPrivateKey(%s): %v", fmtOpt, err)
				}
				if parsed.Algorithm != alg || !PublicKeysMatch(parsed.SPKIDER(), key.SPKIDER()) {
					t.Fatalf("round-trip %s mismatch", fmtOpt)
				}
				parsed.Clear()
			}

			// Corrupted both MUST be rejected.
			badExp := bytes.Clone(key.mlkemExpanded)
			badExp[0] ^= 0x01
			badInner, _ := encodePQCChoice(key.mlkemSeed, badExp, PQCFormatBoth)
			badDER, _ := buildPKCS8DER(key.info.OID, badInner)
			badPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: badDER})
			if _, err := ParseAsymmetricPrivateKey(badPEM, nil); !errors.Is(err, ErrPQCSeedExpandedDiverg) {
				t.Errorf("corrupted ML-KEM both err = %v, want ErrPQCSeedExpandedDiverg", err)
			}
		})
	}

	// X-Wing round-trip.
	t.Run("xwing", func(t *testing.T) {
		key, err := GenerateAsymmetricKey(AlgXWing, GenerateKeyOptions{})
		if err != nil {
			t.Fatalf("GenerateAsymmetricKey(xwing): %v", err)
		}
		defer key.Clear()
		pemBytes, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{})
		if err != nil {
			t.Fatalf("MarshalPrivateKeyPEM: %v", err)
		}
		parsed, err := ParseAsymmetricPrivateKey(pemBytes, nil)
		if err != nil {
			t.Fatalf("ParseAsymmetricPrivateKey: %v", err)
		}
		defer parsed.Clear()
		if parsed.Algorithm != AlgXWing || !PublicKeysMatch(parsed.SPKIDER(), key.SPKIDER()) {
			t.Fatal("xwing round-trip mismatch")
		}
	})
}

func TestClassicalAndImportFormatsRoundTrip(t *testing.T) {
	algs := []AsymmetricAlgorithm{
		AlgRSA2048, AlgECDSAP224, AlgECDSAP256, AlgECDSAP384, AlgECDSAP521,
		AlgEd25519, AlgEd448, AlgX25519, AlgX448,
	}
	for _, alg := range algs {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatalf("GenerateAsymmetricKey(%s): %v", alg, err)
			}
			defer key.Clear()

			privPEM, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{})
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM: %v", err)
			}
			pubPEM, err := MarshalPublicKeyPEM(key)
			if err != nil {
				t.Fatalf("MarshalPublicKeyPEM: %v", err)
			}
			if !bytes.Contains(pubPEM, []byte("BEGIN PUBLIC KEY")) {
				t.Fatal("expected PUBLIC KEY PEM")
			}

			parsed, err := ParseAsymmetricPrivateKey(privPEM, nil)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey: %v", err)
			}
			defer parsed.Clear()
			if parsed.Algorithm != alg || !PublicKeysMatch(parsed.SPKIDER(), key.SPKIDER()) {
				t.Fatalf("round-trip mismatch for %s", alg)
			}
			if parsed.PublicKeySHA256Hex() != key.PublicKeySHA256Hex() {
				t.Fatalf("PublicKeySHA256Hex mismatch for %s", alg)
			}
			if strings.Contains(key.String(), "BEGIN") {
				t.Errorf("String() leaked key: %s", key.String())
			}
		})
	}

	// PKCS#1 RSA PRIVATE KEY import.
	t.Run("pkcs1-rsa", func(t *testing.T) {
		rk, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pkcs1PEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})
		parsed, err := ParseAsymmetricPrivateKey(pkcs1PEM, nil)
		if err != nil {
			t.Fatalf("ParseAsymmetricPrivateKey(PKCS#1): %v", err)
		}
		defer parsed.Clear()
		if parsed.Algorithm != AlgRSA2048 {
			t.Fatalf("got %s, want rsa-2048", parsed.Algorithm)
		}
	})

	// SEC1 EC PRIVATE KEY import.
	t.Run("sec1-ecdsa", func(t *testing.T) {
		ek, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sec1DER, err := x509.MarshalECPrivateKey(ek)
		if err != nil {
			t.Fatal(err)
		}
		sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
		parsed, err := ParseAsymmetricPrivateKey(sec1PEM, nil)
		if err != nil {
			t.Fatalf("ParseAsymmetricPrivateKey(SEC1): %v", err)
		}
		defer parsed.Clear()
		if parsed.Algorithm != AlgECDSAP384 {
			t.Fatalf("got %s, want ecdsa-p384", parsed.Algorithm)
		}
	})

	// BIND v1.3 import (ECDSA P-256, Ed25519, Ed448).
	zoneName, _ := dns.ParseName("example.com.")
	for _, dnssecAlg := range []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519, dnssec.AlgED448} {
		t.Run("bind-v1.3", func(t *testing.T) {
			dk, err := dnssec.GenerateKeyWithAlgorithm(dnssecAlg, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer dk.Clear()
			exp, err := dnssec.ExportPrivateKey(dk, zoneName, dnssec.ExportBINDPrivate, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer exp.Clear()
			parsed, err := ParseAsymmetricPrivateKey(exp.PrivatePEM, nil)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey(BIND v1.3 alg %d): %v", dnssecAlg, err)
			}
			defer parsed.Clear()
		})
	}
}

func TestExtractCertSPKIDERAndPublicKeysMatch(t *testing.T) {
	// Test with ML-DSA-65 self-signed X.509 certificate created via Go 1.27 crypto/x509.
	key, err := GenerateAsymmetricKey(AlgMLDSA65, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Clear()
	otherKey, err := GenerateAsymmetricKey(AlgMLDSA65, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer otherKey.Clear()

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pqc.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"pqc.example.com", "*.pqc.example.com"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.mldsaKey.Public(), key.mldsaKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(ML-DSA-65): %v", err)
	}

	certSPKI, err := ExtractCertSPKIDER(certDER)
	if err != nil {
		t.Fatalf("ExtractCertSPKIDER: %v", err)
	}
	if !PublicKeysMatch(certSPKI, key.SPKIDER()) {
		t.Fatal("PublicKeysMatch returned false for matching ML-DSA-65 cert and key")
	}
	if PublicKeysMatch(certSPKI, otherKey.SPKIDER()) {
		t.Fatal("PublicKeysMatch returned true for mismatched ML-DSA-65 key")
	}
	if PublicKeysMatch(nil, key.SPKIDER()) {
		t.Fatal("PublicKeysMatch returned true for nil cert SPKI")
	}
}

func TestSLHDSAAll12VariantsRoundTrip(t *testing.T) {
	for _, info := range ListAlgorithms() {
		if info.Family != "slh-dsa" {
			continue
		}
		alg := info.Algorithm
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatalf("GenerateAsymmetricKey(%s): %v", alg, err)
			}
			defer key.Clear()
			pemBytes, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{})
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM: %v", err)
			}
			parsed, err := ParseAsymmetricPrivateKey(pemBytes, nil)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey: %v", err)
			}
			defer parsed.Clear()
			if parsed.Algorithm != alg || !PublicKeysMatch(parsed.SPKIDER(), key.SPKIDER()) {
				t.Fatalf("SLH-DSA %s round-trip mismatch", alg)
			}
		})
	}
}

func TestCompositeMLDSAAll18RoundTripAndTamperDetection(t *testing.T) {
	for _, spec := range compositeSpecs {
		alg := spec.alg
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatalf("GenerateAsymmetricKey(%s): %v", alg, err)
			}
			defer key.Clear()

			// Verify PKCS#8 privateKey is exact raw mldsaSeed (32 B) || tradSK (RFC 10073 §4.2).
			pemBytes, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{})
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM: %v", err)
			}
			block, _ := pem.Decode(pemBytes)
			var pkcs8 struct {
				Version    int
				Algorithm  pkix.AlgorithmIdentifier
				PrivateKey []byte
			}
			if _, err := asn1.Unmarshal(block.Bytes, &pkcs8); err != nil {
				t.Fatalf("unmarshal PKCS#8: %v", err)
			}
			if !pkcs8.Algorithm.Algorithm.Equal(spec.oid) || len(pkcs8.Algorithm.Parameters.FullBytes) != 0 {
				t.Fatalf("wrong OID or unexpected parameters for %s", alg)
			}
			if !bytes.Equal(pkcs8.PrivateKey[:32], key.compMLDSASeed) {
				t.Fatalf("PKCS#8 privateKey does not start with 32-byte mldsaSeed")
			}

			parsed, err := ParseAsymmetricPrivateKey(pemBytes, nil)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey(%s): %v", alg, err)
			}
			defer parsed.Clear()
			if parsed.Algorithm != alg || !PublicKeysMatch(parsed.SPKIDER(), key.SPKIDER()) {
				t.Fatalf("Composite %s round-trip mismatch", alg)
			}

			// Sign + verify + tamper detection on BOTH halves.
			msg := []byte("composite-rfc10073-message")
			sig, err := parsed.SignMessage(msg)
			if err != nil {
				t.Fatalf("SignMessage: %v", err)
			}
			var spki struct {
				Algorithm pkix.AlgorithmIdentifier
				PublicKey asn1.BitString
			}
			_, _ = asn1.Unmarshal(parsed.SPKIDER(), &spki)
			pubBytes := spki.PublicKey.RightAlign()

			if err := verifyComposite(&spec, pubBytes, msg, sig); err != nil {
				t.Fatalf("verifyComposite valid sig failed: %v", err)
			}

			// Flip 1 bit in ML-DSA signature part -> MUST fail.
			tamperedML := bytes.Clone(sig)
			tamperedML[32] ^= 0x01
			if err := verifyComposite(&spec, pubBytes, msg, tamperedML); err == nil {
				t.Fatalf("verifyComposite accepted tampered ML-DSA signature for %s", alg)
			}

			// Flip 1 bit in traditional signature part -> MUST fail.
			tamperedTrad := bytes.Clone(sig)
			tamperedTrad[len(tamperedTrad)-1] ^= 0x01
			if err := verifyComposite(&spec, pubBytes, msg, tamperedTrad); err == nil {
				t.Fatalf("verifyComposite accepted tampered traditional signature for %s", alg)
			}
		})
	}
}

func TestPQCErrorPathsAndSignMessage(t *testing.T) {
	// Nil receiver / invalid inputs.
	var nilKey *AsymmetricKey
	nilKey.Clear()
	if !strings.Contains(nilKey.String(), "<nil>") || nilKey.GoString() != nilKey.String() {
		t.Errorf("nilKey String/GoString = %q / %q", nilKey.String(), nilKey.GoString())
	}
	if _, err := nilKey.SignMessage([]byte("x")); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("nilKey.SignMessage = %v", err)
	}
	if _, err := MarshalPrivateKeyPEM(nil, ExportKeyOptions{}); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("MarshalPrivateKeyPEM(nil) = %v", err)
	}
	if _, err := MarshalPublicKeyPEM(nil); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("MarshalPublicKeyPEM(nil) = %v", err)
	}
	if _, err := CreateAsymmetricCSR(nil, CSRRequest{}); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("CreateAsymmetricCSR(nil) = %v", err)
	}
	if _, err := ExtractCertSPKIDER([]byte("not-der")); err == nil {
		t.Error("ExtractCertSPKIDER accepted invalid DER")
	}

	// SignMessage across classical + PQC signing families + Info()/GoString().
	for _, alg := range []AsymmetricAlgorithm{
		AlgRSA2048, AlgECDSAP224, AlgECDSAP256, AlgECDSAP384, AlgECDSAP521,
		AlgEd25519, AlgEd448, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87,
	} {
		k, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
		if err != nil {
			t.Fatalf("generate %s: %v", alg, err)
		}
		if k.Info().Algorithm != alg || !k.Info().CanSign || k.GoString() != k.String() {
			t.Errorf("unexpected Info/GoString for %s", alg)
		}
		sig, err := k.SignMessage([]byte("direct-sign-message"))
		if err != nil || len(sig) == 0 {
			t.Errorf("SignMessage(%s) failed: %v", alg, err)
		}
		k.Clear()
	}

	// Non-signing SignMessage fails with ErrCannotSign.
	kemKey, err := GenerateAsymmetricKey(AlgMLKEM768, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer kemKey.Clear()
	if _, err := kemKey.SignMessage([]byte("x")); !errors.Is(err, ErrCannotSign) {
		t.Errorf("kemKey.SignMessage = %v, want ErrCannotSign", err)
	}
	if _, err := MarshalPrivateKeyPEM(kemKey, ExportKeyOptions{PQCFormat: "bogus"}); !errors.Is(err, ErrInvalidPQCFormat) {
		t.Errorf("invalid PQCFormat err = %v", err)
	}

	// Malformed private keys and CSRs.
	for _, bad := range [][]byte{
		nil,
		[]byte("   "),
		[]byte("not a key"),
		pem.EncodeToMemory(&pem.Block{Type: "UNKNOWN", Bytes: []byte{1, 2, 3}}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		[]byte("Private-key-format: v9.9\n"),
	} {
		if _, err := ParseAsymmetricPrivateKey(bad, nil); err == nil {
			t.Errorf("ParseAsymmetricPrivateKey(%q) succeeded, want error", bad)
		}
	}
	for _, badCSR := range [][]byte{
		nil,
		[]byte("not-der"),
		[]byte("-----BEGIN WRONG-----\nAAAA\n-----END WRONG-----\n"),
		[]byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"),
	} {
		if _, err := VerifyAsymmetricCSR(badCSR); err == nil {
			t.Errorf("VerifyAsymmetricCSR(%q) succeeded, want error", badCSR)
		}
	}
}
