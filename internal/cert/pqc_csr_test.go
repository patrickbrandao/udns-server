package cert

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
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
		AlgSLHDSASHA2128s,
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

func TestVerifyCustomPKCS10CSRStrictASN1(t *testing.T) {
	key, err := GenerateAsymmetricKey(AlgEd448, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Clear()

	validDER, err := CreateAsymmetricCSR(key, CSRRequest{
		Subject:  pkix.Name{CommonName: "strict.example.com"},
		DNSNames: []string{"strict.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}

	var outer pkcs10CertificationRequest
	if _, err := asn1.Unmarshal(validDER, &outer); err != nil {
		t.Fatal(err)
	}

	// 1. Non-byte-aligned signature BIT STRING (BitLength % 8 != 0) MUST be rejected.
	badSigOuter := struct {
		RequestInfo        asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
	}{
		RequestInfo:        outer.RequestInfo,
		SignatureAlgorithm: outer.SignatureAlgorithm,
		Signature:          asn1.BitString{Bytes: outer.Signature.Bytes, BitLength: outer.Signature.BitLength - 1},
	}
	badSigDER, err := asn1.Marshal(badSigOuter)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAsymmetricCSR(badSigDER); !errors.Is(err, ErrInvalidCSR) {
		t.Errorf("non-byte-aligned signature BIT STRING err = %v, want ErrInvalidCSR", err)
	}

	// 2. Non-byte-aligned SPKI BIT STRING (BitLength % 8 != 0) MUST be rejected.
	var cri pkcs10CertificationRequestInfo
	if _, err := asn1.Unmarshal(outer.RequestInfo.FullBytes, &cri); err != nil {
		t.Fatal(err)
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(cri.PublicKey.FullBytes, &spki); err != nil {
		t.Fatal(err)
	}
	spki.PublicKey.BitLength--
	badSPKIDER, err := asn1.Marshal(spki)
	if err != nil {
		t.Fatal(err)
	}
	criBadSPKI := cri
	criBadSPKI.PublicKey = asn1.RawValue{FullBytes: badSPKIDER}
	criBadSPKIDER, err := asn1.Marshal(criBadSPKI)
	if err != nil {
		t.Fatal(err)
	}
	sigBadSPKI, err := key.SignMessage(criBadSPKIDER)
	if err != nil {
		t.Fatal(err)
	}
	csrBadSPKI, err := asn1.Marshal(struct {
		RequestInfo        asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
	}{
		RequestInfo:        asn1.RawValue{FullBytes: criBadSPKIDER},
		SignatureAlgorithm: outer.SignatureAlgorithm,
		Signature:          asn1.BitString{Bytes: sigBadSPKI, BitLength: len(sigBadSPKI) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAsymmetricCSR(csrBadSPKI); !errors.Is(err, ErrInvalidCSR) {
		t.Errorf("non-byte-aligned SPKI BIT STRING err = %v, want ErrInvalidCSR", err)
	}

	// 3. Trailing bytes inside extensionRequest attribute value MUST be rejected.
	criTrailExt := cri
	origExtBytes := bytes.Clone(cri.Attributes[0].Values[0].FullBytes)
	criTrailExt.Attributes = []pkcs10Attribute{{
		Type:   oidExtensionRequest,
		Values: []asn1.RawValue{{FullBytes: append(origExtBytes, 0x05, 0x00)}},
	}}
	criTrailExtDER, err := asn1.Marshal(criTrailExt)
	if err != nil {
		t.Fatal(err)
	}
	sigTrailExt, err := key.SignMessage(criTrailExtDER)
	if err != nil {
		t.Fatal(err)
	}
	csrTrailExt, err := asn1.Marshal(struct {
		RequestInfo        asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
	}{
		RequestInfo:        asn1.RawValue{FullBytes: criTrailExtDER},
		SignatureAlgorithm: outer.SignatureAlgorithm,
		Signature:          asn1.BitString{Bytes: sigTrailExt, BitLength: len(sigTrailExt) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAsymmetricCSR(csrTrailExt); !errors.Is(err, ErrInvalidCSR) {
		t.Errorf("trailing bytes in extensionRequest err = %v, want ErrInvalidCSR", err)
	}

	// 4. Trailing bytes inside Subject RDNSequence MUST be rejected.
	criTrailSubj := cri
	criTrailSubj.Subject = asn1.RawValue{FullBytes: append(bytes.Clone(cri.Subject.FullBytes), 0x05, 0x00)}
	criTrailSubjDER, err := asn1.Marshal(criTrailSubj)
	if err != nil {
		t.Fatal(err)
	}
	sigTrailSubj, err := key.SignMessage(criTrailSubjDER)
	if err != nil {
		t.Fatal(err)
	}
	csrTrailSubj, err := asn1.Marshal(struct {
		RequestInfo        asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
	}{
		RequestInfo:        asn1.RawValue{FullBytes: criTrailSubjDER},
		SignatureAlgorithm: outer.SignatureAlgorithm,
		Signature:          asn1.BitString{Bytes: sigTrailSubj, BitLength: len(sigTrailSubj) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAsymmetricCSR(csrTrailSubj); !errors.Is(err, ErrInvalidCSR) {
		t.Errorf("trailing bytes in Subject err = %v, want ErrInvalidCSR", err)
	}
}

type fakeSizedPublicKey struct{ size int }

func (f fakeSizedPublicKey) Size() int { return f.size }

func TestTask174AlgorithmFromX509PublicKeyExactRSABits(t *testing.T) {
	// [BAIXO-4] Exact RSA modulus bit lengths succeed via *rsa.PublicKey.
	for _, tc := range []struct {
		bits int
		want AsymmetricAlgorithm
	}{
		{2048, AlgRSA2048},
		{3072, AlgRSA3072},
		{4096, AlgRSA4096},
		{8192, AlgRSA8192},
		{16384, AlgRSA16384},
	} {
		n := new(big.Int).Lsh(big.NewInt(1), uint(tc.bits-1))
		got, err := algorithmFromX509PublicKey(&rsa.PublicKey{N: n, E: 65537})
		if err != nil || got != tc.want {
			t.Errorf("algorithmFromX509PublicKey(%d-bit RSA) = (%q, %v), want (%q, nil)", tc.bits, got, err, tc.want)
		}
	}

	// Non-exact bit length (2047-bit modulus has Size()==256 so Size()*8==2048) MUST be rejected.
	n2047 := new(big.Int).Lsh(big.NewInt(1), 2046)
	if got, err := algorithmFromX509PublicKey(&rsa.PublicKey{N: n2047, E: 65537}); err == nil {
		t.Errorf("2047-bit RSA should be rejected, got %q", got)
	}

	// Nil *rsa.PublicKey or nil N MUST be rejected cleanly.
	var nilRSA *rsa.PublicKey
	if _, err := algorithmFromX509PublicKey(nilRSA); err == nil {
		t.Error("nil *rsa.PublicKey should be rejected")
	}
	if _, err := algorithmFromX509PublicKey(&rsa.PublicKey{}); err == nil {
		t.Error("*rsa.PublicKey with nil N should be rejected")
	}

	// Arbitrary non-RSA type implementing Size() int returning 256 MUST be rejected.
	if got, err := algorithmFromX509PublicKey(fakeSizedPublicKey{size: 256}); err == nil {
		t.Errorf("non-RSA Size()=256 type should be rejected, got %q", got)
	}
}
