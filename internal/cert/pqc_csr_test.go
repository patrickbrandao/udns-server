package cert

import (
	"bytes"
	"crypto/x509/pkix"
	"errors"
	"net"
	"net/url"
	"slices"
	"testing"
)

func TestCreateAndVerifyAsymmetricCSRAllFamilies(t *testing.T) {
	uri, _ := url.Parse("https://example.com/spiffe/web")
	req := CSRRequest{
		Subject:        pkix.Name{CommonName: "example.com"},
		DNSNames:       []string{"example.com", "*.example.com"},
		IPAddresses:    []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10")},
		EmailAddresses: []string{"ops@example.com"},
		URIs:           []*url.URL{uri},
	}

	// Test every signing family: RSA, NIST ECDSA, Ed25519, Ed448, ML-DSA (all 3),
	// SLH-DSA (fast + small across SHA2 and SHAKE), and ALL 18 Composite ML-DSA combinations.
	signingAlgs := []AsymmetricAlgorithm{
		AlgRSA2048,
		AlgECDSAP224, AlgECDSAP256, AlgECDSAP384, AlgECDSAP521,
		AlgEd25519, AlgEd448,
		AlgMLDSA44, AlgMLDSA65, AlgMLDSA87,
		AlgSLHDSASHA2128f, AlgSLHDSASHA2192f, AlgSLHDSASHA2256f,
		AlgSLHDSASHAKE128f, AlgSLHDSASHAKE192f, AlgSLHDSASHAKE256f,
	}
	for _, spec := range compositeSpecs {
		signingAlgs = append(signingAlgs, spec.alg)
	}

	for _, alg := range signingAlgs {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatalf("GenerateAsymmetricKey(%s): %v", alg, err)
			}
			defer key.Clear()

			csrDER, err := CreateAsymmetricCSR(key, req)
			if err != nil {
				t.Fatalf("CreateAsymmetricCSR(%s): %v", alg, err)
			}
			parsed, err := VerifyAsymmetricCSR(csrDER)
			if err != nil {
				t.Fatalf("VerifyAsymmetricCSR(%s) DER: %v", alg, err)
			}
			if parsed.Algorithm != alg {
				t.Errorf("parsed.Algorithm = %s, want %s", parsed.Algorithm, alg)
			}
			if parsed.Subject.CommonName != "example.com" {
				t.Errorf("CommonName = %q, want example.com", parsed.Subject.CommonName)
			}
			if !slices.Equal(parsed.DNSNames, req.DNSNames) {
				t.Errorf("DNSNames = %v, want %v", parsed.DNSNames, req.DNSNames)
			}
			if len(parsed.IPAddresses) != 2 || !parsed.IPAddresses[0].Equal(req.IPAddresses[0]) || !parsed.IPAddresses[1].Equal(req.IPAddresses[1]) {
				t.Errorf("IPAddresses = %v, want %v", parsed.IPAddresses, req.IPAddresses)
			}
			if !slices.Equal(parsed.EmailAddresses, req.EmailAddresses) {
				t.Errorf("EmailAddresses = %v, want %v", parsed.EmailAddresses, req.EmailAddresses)
			}
			if !PublicKeysMatch(parsed.SPKIDER, key.SPKIDER()) {
				t.Errorf("CSR SPKI does not match signing key")
			}

			// Verify PEM round-trip as well.
			csrPEM, err := CreateAsymmetricCSRPEM(key, req)
			if err != nil {
				t.Fatalf("CreateAsymmetricCSRPEM(%s): %v", alg, err)
			}
			if _, err := VerifyAsymmetricCSR(csrPEM); err != nil {
				t.Fatalf("VerifyAsymmetricCSR(%s) PEM: %v", alg, err)
			}

			// Tampering the last byte of signature MUST fail verification.
			tampered := bytes.Clone(csrDER)
			tampered[len(tampered)-1] ^= 0x01
			if _, err := VerifyAsymmetricCSR(tampered); err == nil {
				t.Errorf("VerifyAsymmetricCSR(%s) accepted tampered signature", alg)
			}
		})
	}
}

func TestCSRWithMLDSAExpandedOnlyKey(t *testing.T) {
	key, err := GenerateAsymmetricKey(AlgMLDSA65, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Clear()
	expPEM, err := MarshalPrivateKeyPEM(key, ExportKeyOptions{PQCFormat: PQCFormatExpanded})
	if err != nil {
		t.Fatal(err)
	}
	expKey, err := ParseAsymmetricPrivateKey(expPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer expKey.Clear()

	csrDER, err := CreateAsymmetricCSR(expKey, CSRRequest{
		Subject:  pkix.Name{CommonName: "expanded.example.com"},
		DNSNames: []string{"expanded.example.com"},
	})
	if err != nil {
		t.Fatalf("CreateAsymmetricCSR(expanded ML-DSA-65): %v", err)
	}
	parsed, err := VerifyAsymmetricCSR(csrDER)
	if err != nil {
		t.Fatalf("VerifyAsymmetricCSR(expanded ML-DSA-65): %v", err)
	}
	if parsed.Algorithm != AlgMLDSA65 || !PublicKeysMatch(parsed.SPKIDER, key.SPKIDER()) {
		t.Fatalf("expanded ML-DSA-65 CSR mismatch")
	}
}

func TestCSRRejectsNonSigningAlgorithms(t *testing.T) {
	nonSigning := []AsymmetricAlgorithm{
		AlgMLKEM512, AlgMLKEM768, AlgMLKEM1024, AlgXWing,
		AlgX25519, AlgX448,
		AlgBrainpoolP256r1, AlgBrainpoolP384r1, AlgBrainpoolP512r1,
	}
	for _, alg := range nonSigning {
		t.Run(string(alg), func(t *testing.T) {
			key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer key.Clear()
			if _, err := CreateAsymmetricCSR(key, CSRRequest{DNSNames: []string{"example.com"}}); !errors.Is(err, ErrCannotSign) {
				t.Errorf("CreateAsymmetricCSR(%s) err = %v, want ErrCannotSign", alg, err)
			}
		})
	}
}
