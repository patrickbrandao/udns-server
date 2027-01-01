package cert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"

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
			// Verify Montgomery ladder edge cases: 0*G == O, 1*G == G, 2*G == double(G),
			// 3*G == add(2G, G), n*G == O, (k1+k2)*G == k1*G + k2*G.
			if zx, zy := c.scalarBaseMult(big.NewInt(0)); zx != nil || zy != nil {
				t.Fatalf("%s: 0*G != infinity", alg)
			}
			if nx, ny := c.scalarBaseMult(c.n); nx != nil || ny != nil {
				t.Fatalf("%s: n*G != infinity", alg)
			}
			if x1, y1 := c.scalarBaseMult(big.NewInt(1)); x1 == nil || x1.Cmp(c.gx) != 0 || y1.Cmp(c.gy) != 0 {
				t.Fatalf("%s: 1*G != G", alg)
			}
			dx, dy := c.double(c.gx, c.gy)
			if x2, y2 := c.scalarBaseMult(big.NewInt(2)); x2 == nil || x2.Cmp(dx) != 0 || y2.Cmp(dy) != 0 {
				t.Fatalf("%s: 2*G != double(G)", alg)
			}
			tx, ty := c.add(dx, dy, c.gx, c.gy)
			if x3, y3 := c.scalarBaseMult(big.NewInt(3)); x3 == nil || x3.Cmp(tx) != 0 || y3.Cmp(ty) != 0 {
				t.Fatalf("%s: 3*G != 2G + G", alg)
			}
			k1 := big.NewInt(0x1234567)
			k2 := new(big.Int).Sub(c.n, big.NewInt(0x7654321))
			p1x, p1y := c.scalarBaseMult(k1)
			p2x, p2y := c.scalarBaseMult(k2)
			sumX, sumY := c.add(p1x, p1y, p2x, p2y)
			kSum := new(big.Int).Add(k1, k2)
			kSumX, kSumY := c.scalarBaseMult(kSum)
			if sumX == nil || kSumX == nil || sumX.Cmp(kSumX) != 0 || sumY.Cmp(kSumY) != 0 {
				t.Fatalf("%s: (k1+k2)*G != k1*G + k2*G", alg)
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
			sec1DER, err := marshalBrainpoolSEC1(c, key.brainpoolD, key.brainpoolPub, true, true)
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
	// Independent normative RFC 10073 table mapping each of the 18 composite algorithms
	// to its pre-hash PH, traditional component hash, and RSA-PSS saltLength.
	type rfc10073Expectation struct {
		phKind     compHashKind
		tradHash   crypto.Hash
		pssSaltLen int
	}
	normative := map[AsymmetricAlgorithm]rfc10073Expectation{
		AlgCompositeMLDSA44RSA2048PSS:          {compHashSHA256, crypto.SHA256, 32},
		AlgCompositeMLDSA44RSA2048PKCS15:       {compHashSHA256, crypto.SHA256, 0},
		AlgCompositeMLDSA44Ed25519:             {compHashSHA512, 0, 0},
		AlgCompositeMLDSA44ECDSAP256:           {compHashSHA256, crypto.SHA256, 0},
		AlgCompositeMLDSA65RSA3072PSS:          {compHashSHA512, crypto.SHA256, 32},
		AlgCompositeMLDSA65RSA3072PKCS15:       {compHashSHA512, crypto.SHA256, 0},
		AlgCompositeMLDSA65RSA4096PSS:          {compHashSHA512, crypto.SHA384, 48},
		AlgCompositeMLDSA65RSA4096PKCS15:       {compHashSHA512, crypto.SHA384, 0},
		AlgCompositeMLDSA65ECDSAP256:           {compHashSHA512, crypto.SHA256, 0},
		AlgCompositeMLDSA65ECDSAP384:           {compHashSHA512, crypto.SHA384, 0},
		AlgCompositeMLDSA65ECDSABrainpoolP256r: {compHashSHA512, crypto.SHA256, 0},
		AlgCompositeMLDSA65Ed25519:             {compHashSHA512, 0, 0},
		AlgCompositeMLDSA87ECDSAP384:           {compHashSHA512, crypto.SHA384, 0},
		AlgCompositeMLDSA87ECDSABrainpoolP384r: {compHashSHA512, crypto.SHA384, 0},
		AlgCompositeMLDSA87Ed448:               {compHashSHAKE256, 0, 0},
		AlgCompositeMLDSA87RSA3072PSS:          {compHashSHA512, crypto.SHA256, 32},
		AlgCompositeMLDSA87RSA4096PSS:          {compHashSHA512, crypto.SHA384, 48},
		AlgCompositeMLDSA87ECDSAP521:           {compHashSHA512, crypto.SHA512, 0},
	}
	if len(normative) != len(compositeSpecs) {
		t.Fatalf("normative table has %d entries, want %d", len(normative), len(compositeSpecs))
	}

	hashDigest := func(h crypto.Hash, data []byte) []byte {
		switch h {
		case crypto.SHA256:
			s := sha256.Sum256(data)
			return s[:]
		case crypto.SHA384:
			s := sha512.Sum384(data)
			return s[:]
		case crypto.SHA512:
			s := sha512.Sum512(data)
			return s[:]
		default:
			t.Fatalf("unexpected hash %v", h)
			return nil
		}
	}

	for _, spec := range compositeSpecs {
		alg := spec.alg
		exp := normative[alg]
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			if spec.hashKind != exp.phKind || spec.tradHash != exp.tradHash || spec.pssSaltLen != exp.pssSaltLen {
				t.Fatalf("spec %s mismatch: got (%v, %v, %d), want (%v, %v, %d)",
					alg, spec.hashKind, spec.tradHash, spec.pssSaltLen, exp.phKind, exp.tradHash, exp.pssSaltLen)
			}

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

			// Sign + verify + RFC 10073 wire layout (mldsaSig || tradSig, no 32B randomizer r).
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

			// Independently construct RFC 10073 M' = Prefix || Label || 0x00 || PH(msg) (no r)
			// and verify both ML-DSA and traditional components independently.
			var ph []byte
			switch exp.phKind {
			case compHashSHA256:
				s := sha256.Sum256(msg)
				ph = s[:]
			case compHashSHA512:
				s := sha512.Sum512(msg)
				ph = s[:]
			case compHashSHAKE256:
				ph = sha3.SumSHAKE256(msg, 64)
			}
			mPrime := make([]byte, 0, len(compositeSignaturePrefix)+len(spec.label)+1+len(ph))
			mPrime = append(mPrime, compositeSignaturePrefix...)
			mPrime = append(mPrime, spec.label...)
			mPrime = append(mPrime, 0x00)
			mPrime = append(mPrime, ph...)

			if !bytes.Equal(mPrime, compositeMessageRepresentative(&spec, msg)) {
				t.Fatalf("compositeMessageRepresentative mismatch for %s", alg)
			}

			mlSig := sig[:spec.mldsaSigSize]
			tradSig := sig[spec.mldsaSigSize:]
			mlPubBytes := pubBytes[:spec.mldsaPKSize]
			tradPubBytes := pubBytes[spec.mldsaPKSize:]

			params, _, _, err := mldsaParamsByAlg(spec.mldsaAlg)
			if err != nil {
				t.Fatal(err)
			}
			mlPK, err := mldsa.NewPublicKey(params, mlPubBytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(mlPK, mPrime, mlSig, &mldsa.Options{Context: spec.label}); err != nil {
				t.Fatalf("independent ML-DSA verification failed (r prefix leaked?): %v", err)
			}

			switch spec.tradKind {
			case compTradRSAPSS:
				rpk, err := x509.ParsePKCS1PublicKey(tradPubBytes)
				if err != nil {
					t.Fatal(err)
				}
				if len(sig) != spec.mldsaSigSize+rpk.Size() {
					t.Fatalf("RSA-PSS composite sig len = %d, want %d (mldsa=%d + rsa=%d)", len(sig), spec.mldsaSigSize+rpk.Size(), spec.mldsaSigSize, rpk.Size())
				}
				d := hashDigest(exp.tradHash, mPrime)
				if err := rsa.VerifyPSS(rpk, exp.tradHash, d, tradSig, &rsa.PSSOptions{SaltLength: exp.pssSaltLen, Hash: exp.tradHash}); err != nil {
					t.Fatalf("independent RSA-PSS verify (%v, salt=%d) failed: %v", exp.tradHash, exp.pssSaltLen, err)
				}
				if exp.phKind == compHashSHA512 && exp.tradHash != crypto.SHA512 {
					wrongD := hashDigest(crypto.SHA512, mPrime)
					if err := rsa.VerifyPSS(rpk, crypto.SHA512, wrongD, tradSig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA512}); err == nil {
						t.Fatalf("mixed-hash %s unexpectedly verified with SHA-512", alg)
					}
				}
			case compTradRSAPKCS15:
				rpk, err := x509.ParsePKCS1PublicKey(tradPubBytes)
				if err != nil {
					t.Fatal(err)
				}
				if len(sig) != spec.mldsaSigSize+rpk.Size() {
					t.Fatalf("RSA-PKCS15 composite sig len = %d, want %d", len(sig), spec.mldsaSigSize+rpk.Size())
				}
				d := hashDigest(exp.tradHash, mPrime)
				if err := rsa.VerifyPKCS1v15(rpk, exp.tradHash, d, tradSig); err != nil {
					t.Fatalf("independent RSA-PKCS15 verify (%v) failed: %v", exp.tradHash, err)
				}
				if exp.phKind == compHashSHA512 && exp.tradHash != crypto.SHA512 {
					wrongD := hashDigest(crypto.SHA512, mPrime)
					if err := rsa.VerifyPKCS1v15(rpk, crypto.SHA512, wrongD, tradSig); err == nil {
						t.Fatalf("mixed-hash %s unexpectedly verified with SHA-512", alg)
					}
				}
			case compTradECDSANIST:
				var rs struct{ R, S *big.Int }
				if rest, err := asn1.Unmarshal(tradSig, &rs); err != nil || len(rest) != 0 {
					t.Fatalf("ECDSA tradSig is not exact ASN.1 SEQUENCE (extra bytes?): err=%v rest=%d", err, len(rest))
				}
				if len(sig) != spec.mldsaSigSize+len(tradSig) {
					t.Fatalf("ECDSA composite sig len mismatch")
				}
				epk, err := ecdsa.ParseUncompressedPublicKey(nistCurveByAlg(spec.tradAlg), tradPubBytes)
				if err != nil {
					t.Fatal(err)
				}
				d := hashDigest(exp.tradHash, mPrime)
				if !ecdsa.VerifyASN1(epk, d, tradSig) {
					t.Fatalf("independent ECDSA verify (%v) failed", exp.tradHash)
				}
				if exp.phKind == compHashSHA512 && exp.tradHash != crypto.SHA512 {
					wrongD := hashDigest(crypto.SHA512, mPrime)
					if ecdsa.VerifyASN1(epk, wrongD, tradSig) {
						t.Fatalf("mixed-hash %s unexpectedly verified with SHA-512", alg)
					}
				}
			case compTradECDSABrainpool:
				var rs struct{ R, S *big.Int }
				if rest, err := asn1.Unmarshal(tradSig, &rs); err != nil || len(rest) != 0 {
					t.Fatalf("Brainpool tradSig is not exact ASN.1 SEQUENCE: err=%v rest=%d", err, len(rest))
				}
				bp, _ := brainpoolCurveByAlg(spec.tradAlg)
				d := hashDigest(exp.tradHash, mPrime)
				if !bp.verifyASN1(tradPubBytes, d, tradSig) {
					t.Fatalf("independent Brainpool verify (%v) failed", exp.tradHash)
				}
				if exp.phKind == compHashSHA512 && exp.tradHash != crypto.SHA512 {
					wrongD := hashDigest(crypto.SHA512, mPrime)
					if bp.verifyASN1(tradPubBytes, wrongD, tradSig) {
						t.Fatalf("mixed-hash %s unexpectedly verified with SHA-512", alg)
					}
				}
			case compTradEd25519:
				if len(sig) != spec.mldsaSigSize+ed25519.SignatureSize {
					t.Fatalf("Ed25519 composite sig len = %d, want %d", len(sig), spec.mldsaSigSize+ed25519.SignatureSize)
				}
				if !ed25519.Verify(ed25519.PublicKey(tradPubBytes), mPrime, tradSig) {
					t.Fatalf("independent Ed25519 verify failed")
				}
			case compTradEd448:
				if len(sig) != spec.mldsaSigSize+ed448.SignatureSize {
					t.Fatalf("Ed448 composite sig len = %d, want %d", len(sig), spec.mldsaSigSize+ed448.SignatureSize)
				}
				if !ed448.Verify(ed448.PublicKey(tradPubBytes), mPrime, tradSig, "") {
					t.Fatalf("independent Ed448 verify failed")
				}
			}

			// Flip 1 bit in ML-DSA signature part -> MUST fail.
			tamperedML := bytes.Clone(sig)
			tamperedML[0] ^= 0x01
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

func TestCompositeVerifyRejectsWrongRSAModulusAndExponent(t *testing.T) {
	mlSK, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mlPub := mlSK.PublicKey().Bytes()
	msg := []byte("composite-rsa-size-check")

	for _, bits := range []int{1024, 4096} {
		rk, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatalf("rsa.GenerateKey(%d): %v", bits, err)
		}
		tradPub := x509.MarshalPKCS1PublicKey(&rk.PublicKey)
		compPub := append(bytes.Clone(mlPub), tradPub...)

		for _, alg := range []AsymmetricAlgorithm{AlgCompositeMLDSA44RSA2048PSS, AlgCompositeMLDSA44RSA2048PKCS15} {
			spec, _ := compositeSpecByAlg(alg)
			mPrime := compositeMessageRepresentative(spec, msg)
			mlSig, err := mlSK.Sign(rand.Reader, mPrime, &mldsa.Options{Context: spec.label})
			if err != nil {
				t.Fatal(err)
			}
			h, digest := compositeTradDigest(spec, mPrime)
			var tradSig []byte
			if spec.tradKind == compTradRSAPSS {
				tradSig, err = rsa.SignPSS(rand.Reader, rk, h, digest, &rsa.PSSOptions{SaltLength: spec.pssSaltLen, Hash: h})
			} else {
				tradSig, err = rsa.SignPKCS1v15(rand.Reader, rk, h, digest)
			}
			if err != nil {
				t.Fatal(err)
			}
			sig := append(bytes.Clone(mlSig), tradSig...)
			if err := verifyComposite(spec, compPub, msg, sig); err == nil {
				t.Errorf("verifyComposite(%s) accepted RSA-%d key under RSA-2048 OID", alg, bits)
			}
		}
	}

	// Also reject an even RSA public exponent (E=2) on a 2048-bit modulus.
	rk2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	badPub := &rsa.PublicKey{N: rk2048.N, E: 2}
	spec, _ := compositeSpecByAlg(AlgCompositeMLDSA44RSA2048PSS)
	mPrime := compositeMessageRepresentative(spec, msg)
	mlSig, err := mlSK.Sign(rand.Reader, mPrime, &mldsa.Options{Context: spec.label})
	if err != nil {
		t.Fatal(err)
	}
	compPub := append(bytes.Clone(mlPub), x509.MarshalPKCS1PublicKey(badPub)...)
	sig := append(bytes.Clone(mlSig), make([]byte, 256)...)
	if err := verifyComposite(spec, compPub, msg, sig); err == nil {
		t.Error("verifyComposite accepted RSA key with even exponent E=2")
	}
}

func TestPKCS8TrailingAndV2PublicKeyValidation(t *testing.T) {
	key, err := GenerateAsymmetricKey(AlgMLDSA65, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Clear()

	inner, err := encodePQCChoice(key.mldsaSeed, key.mldsaExpanded, PQCFormatSeed)
	if err != nil {
		t.Fatal(err)
	}
	pubTag := func(unused byte, pub []byte) asn1.RawValue {
		b := make([]byte, 1+len(pub))
		b[0] = unused
		copy(b[1:], pub)
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: false, Bytes: b}
	}

	// 1. version == 0 with unexpected trailing field MUST be rejected.
	v0TrailDER, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		Extra      int
	}{0, pkix.AlgorithmIdentifier{Algorithm: key.info.OID}, inner, 42})
	if err != nil {
		t.Fatal(err)
	}
	v0TrailPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: v0TrailDER})
	if _, err := ParseAsymmetricPrivateKey(v0TrailPEM, nil); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("PKCS#8 v0 with trailing extra: err = %v, want ErrInvalidKey", err)
	}

	// 2. version == 0 with publicKey [1] MUST be rejected.
	v0PubDER, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		PublicKey  asn1.RawValue
	}{0, pkix.AlgorithmIdentifier{Algorithm: key.info.OID}, inner, pubTag(0, key.mldsaPubBytes)})
	if err != nil {
		t.Fatal(err)
	}
	v0PubPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: v0PubDER})
	if _, err := ParseAsymmetricPrivateKey(v0PubPEM, nil); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("PKCS#8 v0 with publicKey [1]: err = %v, want ErrInvalidKey", err)
	}

	// 3. version == 1 with matching publicKey [1] MUST succeed.
	v1ValidDER, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		PublicKey  asn1.RawValue
	}{1, pkix.AlgorithmIdentifier{Algorithm: key.info.OID}, inner, pubTag(0, key.mldsaPubBytes)})
	if err != nil {
		t.Fatal(err)
	}
	v1ValidPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: v1ValidDER})
	parsedV1, err := ParseAsymmetricPrivateKey(v1ValidPEM, nil)
	if err != nil {
		t.Fatalf("PKCS#8 v1 with matching publicKey [1] failed: %v", err)
	}
	defer parsedV1.Clear()
	if !PublicKeysMatch(parsedV1.SPKIDER(), key.SPKIDER()) {
		t.Fatal("PKCS#8 v1 SPKI mismatch")
	}

	// 4. version == 1 with mismatched publicKey [1] MUST be rejected.
	badPub := bytes.Clone(key.mldsaPubBytes)
	badPub[0] ^= 0x01
	v1BadPubDER, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		PublicKey  asn1.RawValue
	}{1, pkix.AlgorithmIdentifier{Algorithm: key.info.OID}, inner, pubTag(0, badPub)})
	if err != nil {
		t.Fatal(err)
	}
	v1BadPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: v1BadPubDER})
	if _, err := ParseAsymmetricPrivateKey(v1BadPubPEM, nil); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("PKCS#8 v1 with mismatched publicKey [1]: err = %v, want ErrInvalidKey", err)
	}

	// 5. version == 1 with non-zero unused bits in publicKey [1] MUST be rejected.
	v1BadBitsDER, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		PublicKey  asn1.RawValue
	}{1, pkix.AlgorithmIdentifier{Algorithm: key.info.OID}, inner, pubTag(3, key.mldsaPubBytes)})
	if err != nil {
		t.Fatal(err)
	}
	v1BadBitsPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: v1BadBitsDER})
	if _, err := ParseAsymmetricPrivateKey(v1BadBitsPEM, nil); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("PKCS#8 v1 with non-zero unused bits: err = %v, want ErrInvalidKey", err)
	}

	// 6. version == 1 with trailing bytes after publicKey [1] MUST be rejected.
	v1TrailDER, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		PublicKey  asn1.RawValue
		Extra      int
	}{1, pkix.AlgorithmIdentifier{Algorithm: key.info.OID}, inner, pubTag(0, key.mldsaPubBytes), 99})
	if err != nil {
		t.Fatal(err)
	}
	v1TrailPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: v1TrailDER})
	if _, err := ParseAsymmetricPrivateKey(v1TrailPEM, nil); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("PKCS#8 v1 with trailing after publicKey [1]: err = %v, want ErrInvalidKey", err)
	}
}

func TestAsymmetricKeyClearZeroesECDSAD(t *testing.T) {
	key, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dRef := key.ecdsaKey.D //nolint:staticcheck // SA1019: verify Clear() zeroes legacy D field in place
	if dRef == nil || dRef.Sign() == 0 {
		t.Fatal("expected non-zero ECDSA private scalar D")
	}
	key.Clear()
	if dRef.Sign() != 0 || key.ecdsaKey != nil {
		t.Errorf("Clear() did not zero ECDSA private scalar D")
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

func TestTask174CompositeECDSARFC10073NoPublicKeyAndZeroing(t *testing.T) {
	// [ALTO-1] All 7 ECDSA Composite ML-DSA combinations (NIST + Brainpool) MUST encode
	// tradSK ECPrivateKey with {version=1, privateKey, parameters [0] namedCurve} and
	// MUST OMIT publicKey [1] per RFC 10073 §4.2, while still tolerating legacy imports
	// that include publicKey [1].
	ecdsaComposites := []AsymmetricAlgorithm{
		AlgCompositeMLDSA44ECDSAP256,
		AlgCompositeMLDSA65ECDSAP256,
		AlgCompositeMLDSA65ECDSAP384,
		AlgCompositeMLDSA65ECDSABrainpoolP256r,
		AlgCompositeMLDSA87ECDSAP384,
		AlgCompositeMLDSA87ECDSABrainpoolP384r,
		AlgCompositeMLDSA87ECDSAP521,
	}

	for _, alg := range ecdsaComposites {
		t.Run(string(alg), func(t *testing.T) {
			k, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatalf("GenerateAsymmetricKey(%s): %v", alg, err)
			}
			defer k.Clear()

			pkcs8DER, err := marshalPrivateKeyPKCS8DER(k, PQCFormatSeed)
			if err != nil {
				t.Fatalf("marshalPrivateKeyPKCS8DER(%s): %v", alg, err)
			}
			defer clear(pkcs8DER)

			var pkcs8 struct {
				Version    int
				Algorithm  pkix.AlgorithmIdentifier
				PrivateKey []byte
			}
			if rest, err := asn1.Unmarshal(pkcs8DER, &pkcs8); err != nil || len(rest) != 0 {
				t.Fatalf("unmarshal PKCS#8(%s): err=%v rest=%d", alg, err, len(rest))
			}
			if len(pkcs8.PrivateKey) <= mldsa.PrivateKeySize {
				t.Fatalf("CompositePrivateKey(%s) too short: %d", alg, len(pkcs8.PrivateKey))
			}
			tradSK := pkcs8.PrivateKey[mldsa.PrivateKeySize:]

			// Inspect raw ASN.1 SEQUENCE fields of tradSK ECPrivateKey.
			var seq asn1.RawValue
			if rest, err := asn1.Unmarshal(tradSK, &seq); err != nil || len(rest) != 0 {
				t.Fatalf("unmarshal tradSK SEQUENCE(%s): err=%v rest=%d", alg, err, len(rest))
			}
			if seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence {
				t.Fatalf("tradSK(%s) expected SEQUENCE, got class=%d tag=%d", alg, seq.Class, seq.Tag)
			}

			var version int
			body, err := asn1.Unmarshal(seq.Bytes, &version)
			if err != nil || version != 1 {
				t.Fatalf("tradSK(%s) version = %d (err=%v), want 1", alg, version, err)
			}
			var privOctets []byte
			body, err = asn1.Unmarshal(body, &privOctets)
			if err != nil || len(privOctets) == 0 {
				t.Fatalf("tradSK(%s) privateKey octets err=%v len=%d", alg, err, len(privOctets))
			}
			sawTag0 := false
			for len(body) > 0 {
				var field asn1.RawValue
				body, err = asn1.Unmarshal(body, &field)
				if err != nil {
					t.Fatalf("tradSK(%s) trailing field unmarshal: %v", alg, err)
				}
				if field.Class == asn1.ClassContextSpecific && field.Tag == 0 {
					sawTag0 = true
				}
				if field.Class == asn1.ClassContextSpecific && field.Tag == 1 {
					t.Fatalf("tradSK(%s) MUST omit publicKey [1] per RFC 10073 §4.2, but tag [1] was present", alg)
				}
			}
			if !sawTag0 {
				t.Fatalf("tradSK(%s) MUST include parameters [0] namedCurve OID", alg)
			}

			// Round-trip parse of the RFC 10073 key without publicKey [1] must succeed and verify signatures.
			pemBytes, err := MarshalPrivateKeyPEM(k, ExportKeyOptions{})
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM(%s): %v", alg, err)
			}
			defer clear(pemBytes)
			parsed, err := ParseAsymmetricPrivateKey(pemBytes, nil)
			if err != nil {
				t.Fatalf("ParseAsymmetricPrivateKey(%s): %v", alg, err)
			}
			defer parsed.Clear()
			if parsed.Algorithm != alg || !PublicKeysMatch(parsed.SPKIDER(), k.SPKIDER()) {
				t.Fatalf("round-trip mismatch for %s", alg)
			}
			spec, ok := compositeSpecByAlg(alg)
			if !ok {
				t.Fatalf("compositeSpecByAlg(%s) not found", alg)
			}
			msg := []byte("rfc10073-composite-ecdsa-verify")
			sig, err := parsed.SignMessage(msg)
			if err != nil {
				t.Fatalf("SignMessage(%s): %v", alg, err)
			}
			var spki struct {
				Algorithm pkix.AlgorithmIdentifier
				PublicKey asn1.BitString
			}
			if _, err := asn1.Unmarshal(parsed.SPKIDER(), &spki); err != nil {
				t.Fatalf("unmarshal SPKI(%s): %v", alg, err)
			}
			if err := verifyComposite(spec, spki.PublicKey.RightAlign(), msg, sig); err != nil {
				t.Fatalf("verifyComposite(%s): %v", alg, err)
			}

			// Tolerant import: build a legacy tradSK WITH publicKey [1] and confirm parser still accepts it.
			var legacyTradSK []byte
			if spec.tradKind == compTradECDSANIST {
				legacyTradSK, err = x509.MarshalECPrivateKey(k.compTradKey.ecdsaKey)
			} else {
				legacyTradSK, err = marshalBrainpoolSEC1(k.compTradKey.brainpoolCurve, k.compTradKey.brainpoolD, k.compTradKey.brainpoolPub, true, true)
			}
			if err != nil {
				t.Fatalf("marshal legacy tradSK(%s): %v", alg, err)
			}
			defer clear(legacyTradSK)
			legacyParsedTrad, err := parseCompositeTradPrivateBytes(spec, legacyTradSK)
			if err != nil {
				t.Fatalf("parseCompositeTradPrivateBytes(%s) rejected legacy key with publicKey [1]: %v", alg, err)
			}
			defer legacyParsedTrad.Clear()
			if !PublicKeysMatch(legacyParsedTrad.SPKIDER(), k.compTradKey.SPKIDER()) {
				t.Fatalf("legacy tolerant import SPKI mismatch for %s", alg)
			}
		})
	}

	// [BAIXO-3] clearRSAPrivateKey zeroes Precomputed.CRTValues as well as D/Primes/Dp/Dq/Qinv.
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	crtExp := new(big.Int).SetInt64(1234567)
	crtCoeff := new(big.Int).SetInt64(7654321)
	crtR := new(big.Int).SetInt64(9876543)
	rk.Precomputed.CRTValues = []rsa.CRTValue{{Exp: crtExp, Coeff: crtCoeff, R: crtR}} //nolint:staticcheck // SA1019: testing CRTValues zeroing (D-0064)
	clearRSAPrivateKey(rk)
	if rk.Precomputed.CRTValues != nil { //nolint:staticcheck // SA1019: testing CRTValues zeroing (D-0064)
		t.Fatalf("expected CRTValues slice to be nil after clearRSAPrivateKey")
	}
	if crtExp.Sign() != 0 || crtCoeff.Sign() != 0 || crtR.Sign() != 0 {
		t.Fatalf("expected CRTValue big.Ints to be zeroed, got exp=%v coeff=%v r=%v", crtExp, crtCoeff, crtR)
	}
}
