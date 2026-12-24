package dnssec

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
)

func TestSupportedAlgorithmsAndParams(t *testing.T) {
	supported := []struct {
		alg  uint8
		name string
		bits int
	}{
		{AlgRSASHA256, "RSASHA256", 2048},
		{AlgRSASHA256, "RSASHA256", 3072},
		{AlgRSASHA512, "RSASHA512", 2048},
		{AlgECDSAP256SHA256, "ECDSAP256SHA256", 0},
		{AlgECDSAP384SHA384, "ECDSAP384SHA384", 0},
		{AlgED25519, "ED25519", 0},
		{AlgED448, "ED448", 0},
	}
	for _, tc := range supported {
		if !SupportedAlgorithm(tc.alg) {
			t.Errorf("SupportedAlgorithm(%d) = false, want true", tc.alg)
		}
		if got := AlgorithmName(tc.alg); got != tc.name {
			t.Errorf("AlgorithmName(%d) = %q, want %q", tc.alg, got, tc.name)
		}
		if parsed, err := ParseAlgorithm(tc.name); err != nil || parsed != tc.alg {
			t.Errorf("ParseAlgorithm(%q) = %d, %v", tc.name, parsed, err)
		}
		if _, err := ValidateKeyParams(tc.alg, tc.bits); err != nil {
			t.Errorf("ValidateKeyParams(%d, %d): %v", tc.alg, tc.bits, err)
		}
	}
	// Default RSA bits when 0 is supplied.
	if bits, err := ValidateKeyParams(AlgRSASHA256, 0); err != nil || bits != DefaultRSABits {
		t.Errorf("ValidateKeyParams(8, 0) = %d, %v", bits, err)
	}
	// Numeric parsing and aliases.
	for in, want := range map[string]uint8{"8": 8, "10": 10, "13": 13, "14": 14, "15": 15, "16": 16, "ecdsap256": 13, "ecdsap384": 14} {
		got, err := ParseAlgorithm(in)
		if err != nil || got != want {
			t.Errorf("ParseAlgorithm(%q) = %d, %v, want %d", in, got, err, want)
		}
	}
	// Obsolete RFC 8624 and unknown algorithms must be rejected.
	for _, bad := range []uint8{0, 1, 3, 5, 6, 7, 12, 17, 255} {
		if SupportedAlgorithm(bad) {
			t.Errorf("SupportedAlgorithm(%d) = true, want false", bad)
		}
		if _, err := ValidateKeyParams(bad, 0); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("ValidateKeyParams(%d, 0) = %v, want ErrUnsupportedAlgorithm", bad, err)
		}
		if _, err := GenerateKeyWithAlgorithm(bad, 0); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("GenerateKeyWithAlgorithm(%d) = %v, want ErrUnsupportedAlgorithm", bad, err)
		}
		if _, err := ParsePrivateKeyWithAlgorithm(bad, []byte{1, 2, 3}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("ParsePrivateKeyWithAlgorithm(%d) = %v, want ErrUnsupportedAlgorithm", bad, err)
		}
	}
	for _, badStr := range []string{"1", "5", "7", "RSASHA1", "RSAMD5", "999", "-1", "unknown"} {
		if _, err := ParseAlgorithm(badStr); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("ParseAlgorithm(%q) = %v, want ErrUnsupportedAlgorithm", badStr, err)
		}
	}
	if AlgorithmName(99) != "99" {
		t.Errorf("AlgorithmName(99) = %q", AlgorithmName(99))
	}
	// RSA < 2048 bits or non-standard bit sizes must be rejected; key_bits on non-RSA rejected.
	for _, badBits := range []int{512, 1024, 1536, 2047, 4097, 8192} {
		if _, err := ValidateKeyParams(AlgRSASHA256, badBits); !errors.Is(err, ErrWeakKeySize) {
			t.Errorf("ValidateKeyParams(8, %d) = %v, want ErrWeakKeySize", badBits, err)
		}
	}
	if _, err := ValidateKeyParams(AlgED25519, 2048); err == nil {
		t.Error("ValidateKeyParams(15, 2048) succeeded, want error")
	}
	// Weak 1024-bit RSA key must be rejected by ParsePublicKey and ParsePrivateKeyWithAlgorithm.
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: intentionally weak key to verify rejection
	must(t, err)
	if _, err := ParsePrivateKeyWithAlgorithm(AlgRSASHA256, x509.MarshalPKCS1PrivateKey(weakRSA)); !errors.Is(err, ErrPrivateKey) {
		t.Errorf("weak RSA private key accepted: %v", err)
	}
	weakPub := append([]byte{1, 1, 3, AlgRSASHA256}, encodeRSAPublicKey(&weakRSA.PublicKey)...)
	if _, err := ParsePublicKey(weakPub); !errors.Is(err, ErrPublicKey) {
		t.Errorf("weak RSA public key accepted: %v", err)
	}
}

func TestAllAlgorithmsSignAndValidate(t *testing.T) {
	origin := mustName(t, "example.com")
	zoneLines := soaLine + "@ NS ns1.example.com.\nns1 A 192.0.2.1\nwww A 192.0.2.2\n*.wild TXT hello\nsub NS ns1.sub\nns1.sub A 192.0.2.9\n"

	cases := []struct {
		name string
		alg  uint8
		bits int
	}{
		{"RSASHA256-2048", AlgRSASHA256, 2048},
		{"RSASHA512-2048", AlgRSASHA512, 2048},
		{"ECDSAP256", AlgECDSAP256SHA256, 0},
		{"ECDSAP384", AlgECDSAP384SHA384, 0},
		{"ED25519", AlgED25519, 0},
		{"ED448", AlgED448, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, err := GenerateKeyWithAlgorithm(tc.alg, tc.bits)
			must(t, err)
			if k.Public().Algorithm() != tc.alg {
				t.Fatalf("algorithm = %d, want %d", k.Public().Algorithm(), tc.alg)
			}
			if tc.bits > 0 && k.Public().KeyBits() != tc.bits {
				t.Fatalf("bits = %d, want %d", k.Public().KeyBits(), tc.bits)
			}
			// Round-trip private and public key serialization.
			parsedPriv, err := ParsePrivateKeyWithAlgorithm(tc.alg, k.Secret())
			must(t, err)
			if parsedPriv.Public() != k.Public() || !bytes.Equal(parsedPriv.Secret(), k.Secret()) {
				t.Fatal("private key round-trip mismatch")
			}
			parsedPub, err := ParsePublicKey(k.Public().AppendData(nil))
			must(t, err)
			if parsedPub != k.Public() {
				t.Fatal("public key round-trip mismatch")
			}
			// Both SHA-256 and SHA-384 DS records must be valid.
			dsList := k.Public().DSRecords(origin)
			if len(dsList) != 2 || dsList[0][3] != DigestSHA256 || dsList[1][3] != DigestSHA384 {
				t.Fatalf("unexpected DSRecords: %d", len(dsList))
			}
			for _, d := range dsList {
				must(t, dns.ValidateData(dns.TypeDS, d))
			}

			for _, denial := range denials() {
				cfg := Config{Denial: denial, Keys: []*PrivateKey{k}}
				zone := newZone(t, origin, setsOf(t, origin, zoneLines), cfg)
				sz := SizeOfKeys(zone, denial, []PublicKey{k.Public()})
				if sz.Memory() <= 0 || sz.AverageSignatureBytes() <= 0 {
					t.Fatalf("invalid SizeOfKeys: %+v", sz)
				}
				z, _ := signAll(t, zone, cfg, nil, testNow)
				checkZone(t, z, testNow)
				if z.Size().Memory() <= 0 {
					t.Fatal("zone Size.Memory() <= 0")
				}

				// Verify TrustedKeys with both SHA-256 and SHA-384 DS records independently.
				_, dnskeyAns, _ := z.answer(t, origin, dns.TypeDNSKEY)
				for _, d := range dsList {
					if _, err := validate.TrustedKeys(origin, [][]byte{d}, dnskeyAns, testNow); err != nil {
						t.Errorf("%s DS digest %d failed TrustedKeys: %v", denial, d[3], err)
					}
				}
				// Verify positive, wildcard, NXDOMAIN, NODATA and delegation answers.
				if got := checkAnswer(t, z, mustName(t, "www.example.com"), dns.TypeA); got != validate.Positive {
					t.Errorf("%s www A = %q", denial, got)
				}
				if got := checkAnswer(t, z, mustName(t, "x.wild.example.com"), dns.TypeTXT); got != validate.Positive {
					t.Errorf("%s wildcard TXT = %q", denial, got)
				}
				if got := checkAnswer(t, z, mustName(t, "missing.example.com"), dns.TypeA); got != validate.NoName {
					t.Errorf("%s missing A = %q", denial, got)
				}
				if got := checkAnswer(t, z, mustName(t, "www.example.com"), dns.TypeAAAA); got != validate.NoData {
					t.Errorf("%s www AAAA = %q", denial, got)
				}
				if got := checkAnswer(t, z, mustName(t, "a.sub.example.com"), dns.TypeA); got != validate.UnsignedDelegation {
					t.Errorf("%s delegation = %q", denial, got)
				}
			}
		})
	}
}

func TestStartWithPublishedAlgorithmRollover(t *testing.T) {
	origin := mustName(t, "example.com")
	oldKey, err := GenerateKeyWithAlgorithm(AlgECDSAP256SHA256, 0)
	must(t, err)
	newKey, err := GenerateKeyWithAlgorithm(AlgED25519, 0, oldKey.Public())
	must(t, err)

	// Step 1 of RFC 6781 §4.1.4: both keys sign, but only oldKey is published in DNSKEY.
	sets := setsOf(t, origin, soaLine+"www A 192.0.2.1\n")
	apex, err := ApexSets(origin, 3600, NSEC3, oldKey.Public())
	must(t, err)
	zone, _ := dns.NewZone(origin, append(sets, apex...))

	cfg := Config{Denial: NSEC3, Keys: []*PrivateKey{oldKey, newKey}}
	// Normal Start rejects because newKey is not in DNSKEY.
	if _, err := Start(zone, cfg, nil); !errors.Is(err, ErrApex) {
		t.Fatalf("Start without published newKey = %v, want ErrApex", err)
	}
	// StartWithPublished allows signing with both while only oldKey is in DNSKEY.
	s, err := StartWithPublished(zone, cfg, []PublicKey{oldKey.Public()}, nil)
	must(t, err)
	must(t, s.Sign(testNow, 1000))
	z, err := s.Finish()
	must(t, err)

	// Every RRset must have 2 signatures (one alg 13, one alg 15).
	sigs := z.Signatures(0)
	if sigs.Len() != 2 {
		t.Fatalf("sigs.Len() = %d, want 2", sigs.Len())
	}
	if sigs.At(0).Algorithm() != AlgECDSAP256SHA256 || sigs.At(1).Algorithm() != AlgED25519 {
		t.Fatalf("sig algorithms = %d, %d, want 13, 15", sigs.At(0).Algorithm(), sigs.At(1).Algorithm())
	}
	// A validating resolver trusting oldKey validates answers cleanly even with unannounced alg 15 RRSIGs present (RFC 6781 §4.1.4).
	vOld := &validate.Validator{Zone: origin, Keys: [][]byte{oldKey.Public().AppendData(nil)}, Now: testNow}
	rcode, ans, auth := z.answer(t, mustName(t, "www.example.com"), dns.TypeA)
	if _, err := vOld.Response(dns.Question{Name: mustName(t, "www.example.com"), Type: dns.TypeA, Class: dns.ClassIN}, rcode, ans, auth, nil); err != nil {
		t.Fatalf("validator trusting oldKey failed on step 1 response: %v", err)
	}
	// With both keys trusted, every RRSIG in the zone verifies.
	vBoth := &validate.Validator{Zone: origin, Keys: [][]byte{oldKey.Public().AppendData(nil), newKey.Public().AppendData(nil)}, Now: testNow}
	must(t, vBoth.Records(z.records(t)))
}

func TestParseErrorsAllAlgorithms(t *testing.T) {
	// Invalid private keys for P-384, Ed25519, Ed448, RSA.
	for _, tc := range []struct {
		alg uint8
		sec []byte
	}{
		{AlgECDSAP384SHA384, make([]byte, 48)},
		{AlgECDSAP384SHA384, []byte{1, 2}},
		{AlgED25519, []byte{1, 2}},
		{AlgED448, []byte{1, 2}},
		{AlgRSASHA256, []byte{1, 2}},
		{AlgRSASHA512, []byte{1, 2}},
	} {
		if _, err := ParsePrivateKeyWithAlgorithm(tc.alg, tc.sec); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("ParsePrivateKeyWithAlgorithm(%d) = %v, want ErrPrivateKey", tc.alg, err)
		}
	}
	// Invalid public keys for P-384, Ed25519, Ed448, RSA.
	head := func(alg uint8, raw []byte) []byte {
		return append([]byte{1, 1, 3, alg}, raw...)
	}
	for _, raw := range [][]byte{
		head(AlgECDSAP384SHA384, make([]byte, 10)),
		head(AlgECDSAP384SHA384, make([]byte, point384Len)),
		head(AlgED25519, make([]byte, 10)),
		head(AlgED448, make([]byte, 10)),
		head(AlgRSASHA256, []byte{1, 3}),
		head(AlgRSASHA256, []byte{0, 0, 1, 3, 1, 2, 3}),
		head(AlgRSASHA256, []byte{1, 0, 1, 2, 3}),
		head(AlgRSASHA256, []byte{1, 2, 1, 2, 3}), // even exponent
		head(AlgRSASHA256, []byte{5, 1, 2, 3, 4, 5, 1, 2}),
		head(AlgRSASHA256, []byte{1, 3, 0, 1, 2}), // leading zero modulus
		head(AlgRSASHA512, []byte{0, 1, 0}),       // truncated 3-byte exponent
		head(5, make([]byte, 64)),                 // obsolete RSASHA1
	} {
		if _, err := ParsePublicKey(raw); !errors.Is(err, ErrPublicKey) {
			t.Errorf("ParsePublicKey(%x) = %v, want ErrPublicKey", raw[:min(len(raw), 8)], err)
		}
	}
	// Zero Signature edge methods.
	var zero Signature
	if zero.KeyTag() != 0 || zero.Algorithm() != 0 || len(zero.AppendData(nil, dns.Name{})) != 0 {
		t.Error("zero Signature did not return zero values")
	}
	// RSA 3-byte exponent encoding helper coverage (artificial >255 byte exponent).
	bigExp := new(big.Int).Lsh(big.NewInt(1), 2048)
	_ = encodeRSAPublicKey(&rsa.PublicKey{N: bigExp, E: 65537})
	// Unknown algorithm PublicKey.SignatureBytes fallback.
	if (PublicKey{algorithm: 99}).SignatureBytes() != pointLen {
		t.Error("unexpected fallback SignatureBytes")
	}
	if (PublicKey{algorithm: AlgRSASHA256}).SignatureBytes() != DefaultRSABits/8 {
		t.Error("unexpected default RSA SignatureBytes")
	}
}
