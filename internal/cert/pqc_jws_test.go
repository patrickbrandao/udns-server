package cert

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestJWSAllAlgorithmsIncludingRFC9964MLDSA(t *testing.T) {
	cases := []struct {
		alg     AsymmetricAlgorithm
		wantJWS string
		wantKty string
	}{
		{AlgECDSAP256, JWSAlgES256, "EC"},
		{AlgECDSAP384, JWSAlgES384, "EC"},
		{AlgRSA2048, JWSAlgRS256, "RSA"},
		{AlgEd25519, JWSAlgEdDSA, "OKP"},
		{AlgMLDSA44, JWSAlgMLDSA44, "AKP"},
		{AlgMLDSA65, JWSAlgMLDSA65, "AKP"},
		{AlgMLDSA87, JWSAlgMLDSA87, "AKP"},
	}

	payload := []byte(`{"termsOfServiceAgreed":true}`)
	const (
		reqURL = "https://acme.example.net/new-account"
		nonce  = "test-nonce-123456"
		kid    = "https://acme.example.net/acct/42"
	)

	for _, tc := range cases {
		t.Run(tc.wantJWS, func(t *testing.T) {
			t.Parallel()
			key, err := GenerateAsymmetricKey(tc.alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatalf("GenerateAsymmetricKey(%s): %v", tc.alg, err)
			}
			defer key.Clear()

			gotAlg, err := JWSAlgorithmForKey(key)
			if err != nil || gotAlg != tc.wantJWS {
				t.Fatalf("JWSAlgorithmForKey = %q, %v; want %q", gotAlg, err, tc.wantJWS)
			}

			// Canonical JWK JSON check (RFC 7638 / RFC 9964).
			jwkJSON, err := MarshalPublicJWK(key)
			if err != nil {
				t.Fatalf("MarshalPublicJWK: %v", err)
			}
			if tc.wantKty == "AKP" {
				// RFC 9964 strict lexicographic key order: "alg", "kty", "pub".
				wantPrefix := `{"alg":"` + tc.wantJWS + `","kty":"AKP","pub":"`
				if !strings.HasPrefix(string(jwkJSON), wantPrefix) {
					t.Fatalf("AKP JWK %s does not match RFC 9964 canonical order %s...", jwkJSON, wantPrefix)
				}
			}

			thumb, err := JWKThumbprint(key)
			if err != nil || len(thumb) != 43 { // 32 bytes SHA-256 base64url raw = 43 chars
				t.Fatalf("JWKThumbprint = %q (len %d), err=%v", thumb, len(thumb), err)
			}

			// 1. Sign with embedded JWK (kid == "").
			signedJWK, err := SignJWS(key, "", nonce, reqURL, payload)
			if err != nil {
				t.Fatalf("SignJWS(jwk): %v", err)
			}
			// Verify using embedded JWK (key == nil).
			hdr, gotPayload, err := VerifyJWS(signedJWK, nil)
			if err != nil {
				t.Fatalf("VerifyJWS(embedded jwk): %v", err)
			}
			if hdr.Alg != tc.wantJWS || hdr.Nonce != nonce || hdr.URL != reqURL || !bytes.Equal(gotPayload, payload) {
				t.Fatalf("VerifyJWS mismatch: hdr=%+v payload=%q", hdr, gotPayload)
			}
			// Verify using explicit key.
			if _, _, err := VerifyJWS(signedJWK, key); err != nil {
				t.Fatalf("VerifyJWS(explicit key): %v", err)
			}

			// 2. Sign with KID and POST-as-GET (payload == nil).
			signedKID, err := SignJWS(key, kid, nonce, reqURL, nil)
			if err != nil {
				t.Fatalf("SignJWS(kid, POST-as-GET): %v", err)
			}
			hdr2, gotPayload2, err := VerifyJWS(signedKID, key)
			if err != nil {
				t.Fatalf("VerifyJWS(kid): %v", err)
			}
			if hdr2.KID != kid || len(gotPayload2) != 0 {
				t.Fatalf("POST-as-GET mismatch: hdr=%+v payload=%q", hdr2, gotPayload2)
			}
			// Without key and without embedded JWK must fail.
			if _, _, err := VerifyJWS(signedKID, nil); err == nil {
				t.Fatal("VerifyJWS(kid, nil key) should fail")
			}

			// 3. Tampered signature must fail.
			var raw jwsBody
			_ = json.Unmarshal(signedJWK, &raw)
			sigBytes, _ := base64.RawURLEncoding.DecodeString(raw.Signature)
			sigBytes[0] ^= 0xff
			raw.Signature = base64.RawURLEncoding.EncodeToString(sigBytes)
			tampered, err := json.Marshal(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := VerifyJWS(tampered, nil); err == nil {
				t.Fatal("VerifyJWS accepted tampered signature")
			}

			// 4. EAB HS256 binding over this account key's JWK.
			eabKey := []byte("0123456789abcdef0123456789abcdef")
			eabJWS, err := SignJWSEAB("eab-kid-1", eabKey, key, reqURL)
			if err != nil {
				t.Fatalf("SignJWSEAB: %v", err)
			}
			eabHdr, eabPayload, err := VerifyJWSEAB(eabJWS, eabKey)
			if err != nil {
				t.Fatalf("VerifyJWSEAB: %v", err)
			}
			if eabHdr.Alg != JWSAlgHS256 || eabHdr.KID != "eab-kid-1" || !bytes.Equal(eabPayload, jwkJSON) {
				t.Fatalf("EAB verification mismatch: hdr=%+v payload=%s", eabHdr, eabPayload)
			}
			if _, _, err := VerifyJWSEAB(eabJWS, []byte("wrong-hmac-key")); err == nil {
				t.Fatal("VerifyJWSEAB accepted wrong HMAC key")
			}
		})
	}
}

func TestJWSRejectsUnsupportedAlgorithms(t *testing.T) {
	for _, alg := range []AsymmetricAlgorithm{AlgMLKEM768, AlgECDSAP521, AlgEd448} {
		key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer key.Clear()
		if _, err := SignJWS(key, "", "nonce", "https://acme.example.net/dir", []byte("{}")); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("SignJWS(%s) err = %v, want ErrUnsupportedAlgorithm", alg, err)
		}
	}
}
