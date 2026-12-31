package cert

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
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

func TestDecodeEABHMACKeyAndSignJWSEABFromEncoded(t *testing.T) {
	rawWant := []byte("0123456789abcdef0123456789abcdef!")
	unpadded := base64.RawURLEncoding.EncodeToString(rawWant)
	padded := base64.URLEncoding.EncodeToString(rawWant)

	for name, enc := range map[string]string{"unpadded": unpadded, "padded": padded} {
		got, err := DecodeEABHMACKey(enc)
		if err != nil {
			t.Fatalf("DecodeEABHMACKey(%s): %v", name, err)
		}
		if !bytes.Equal(got, rawWant) {
			t.Fatalf("DecodeEABHMACKey(%s) = %x, want %x", name, got, rawWant)
		}
		clear(got)
	}

	// Invalid inputs must fail without echoing the secret.
	for _, bad := range []string{
		"",
		"secret with spaces",
		"not+valid/base64url",
		"zzzzz",
		"YWJj=",
		"====",
		"bad!secret_marker",
	} {
		if _, err := DecodeEABHMACKey(bad); err == nil {
			t.Errorf("DecodeEABHMACKey(%q) succeeded, want error", bad)
		} else if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("DecodeEABHMACKey(%q) echoed input in error: %v", bad, err)
		}
	}

	acctKey, err := GenerateAsymmetricKey(AlgMLDSA65, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer acctKey.Clear()

	const newAcctURL = "https://acme.example.net/new-account"
	eabJWS, err := SignJWSEABFromEncoded("eab-kid-encoded", padded, acctKey, newAcctURL)
	if err != nil {
		t.Fatalf("SignJWSEABFromEncoded: %v", err)
	}
	hdr, payload, err := VerifyJWSEAB(eabJWS, rawWant)
	if err != nil {
		t.Fatalf("VerifyJWSEAB: %v", err)
	}
	wantJWK, _ := MarshalPublicJWK(acctKey)
	if hdr.KID != "eab-kid-encoded" || hdr.URL != newAcctURL || !bytes.Equal(payload, wantJWK) {
		t.Fatalf("VerifyJWSEAB mismatch: hdr=%+v payload=%s", hdr, payload)
	}
}

func mustMarshalTestJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func TestVerifyJWSAndEABStrictChecks(t *testing.T) {
	acctKey, err := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer acctKey.Clear()

	jwkJSON, err := MarshalPublicJWK(acctKey)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Both kid and jwk in protected header MUST be rejected (RFC 8555 §6.2).
	bothHdr := mustMarshalTestJSON(t, JWSHeader{
		Alg:   JWSAlgES256,
		KID:   "https://acme.example.net/acct/1",
		JWK:   jwkJSON,
		Nonce: "n1",
		URL:   "https://acme.example.net/order",
	})
	bothJWS := mustMarshalTestJSON(t, jwsBody{
		Protected: base64.RawURLEncoding.EncodeToString(bothHdr),
		Payload:   base64.RawURLEncoding.EncodeToString([]byte(`{}`)),
		Signature: base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
	})
	if _, _, err := VerifyJWS(bothJWS, acctKey); err == nil {
		t.Error("VerifyJWS accepted protected header with both kid and jwk")
	}

	// 2. RS256 with RSA-1024 (< 2048 bits) MUST be rejected.
	rk1024, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: intentionally weak 1024-bit RSA key to verify rejection
	if err != nil {
		t.Fatal(err)
	}
	jwk1024 := mustMarshalTestJSON(t, jwkRSA{
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rk1024.E)).Bytes()),
		Kty: "RSA",
		N:   base64.RawURLEncoding.EncodeToString(rk1024.N.Bytes()),
	})
	hdr1024 := mustMarshalTestJSON(t, JWSHeader{Alg: JWSAlgRS256, JWK: jwk1024, Nonce: "n", URL: "https://acme.example.net/new-acct"})
	prot1024 := base64.RawURLEncoding.EncodeToString(hdr1024)
	pay1024 := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
	sum1024 := sha256.Sum256([]byte(prot1024 + "." + pay1024))
	sig1024, err := rsa.SignPKCS1v15(rand.Reader, rk1024, crypto.SHA256, sum1024[:])
	if err != nil {
		t.Fatal(err)
	}
	jws1024 := mustMarshalTestJSON(t, jwsBody{
		Protected: prot1024,
		Payload:   pay1024,
		Signature: base64.RawURLEncoding.EncodeToString(sig1024),
	})
	if _, _, err := VerifyJWS(jws1024, nil); err == nil {
		t.Error("VerifyJWS accepted RS256 with 1024-bit RSA key")
	}

	// 3. RS256 with even exponent (e=2) or e=1 MUST be rejected.
	rk2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, badE := range []int64{1, 2} {
		jwkBadE := mustMarshalTestJSON(t, jwkRSA{
			E:   base64.RawURLEncoding.EncodeToString(big.NewInt(badE).Bytes()),
			Kty: "RSA",
			N:   base64.RawURLEncoding.EncodeToString(rk2048.N.Bytes()),
		})
		hdrBadE := mustMarshalTestJSON(t, JWSHeader{Alg: JWSAlgRS256, JWK: jwkBadE, Nonce: "n", URL: "https://acme.example.net/new-acct"})
		jwsBadE := mustMarshalTestJSON(t, jwsBody{
			Protected: base64.RawURLEncoding.EncodeToString(hdrBadE),
			Payload:   pay1024,
			Signature: base64.RawURLEncoding.EncodeToString(make([]byte, 256)),
		})
		if _, _, err := VerifyJWS(jwsBadE, nil); err == nil {
			t.Errorf("VerifyJWS accepted RS256 with invalid exponent e=%d", badE)
		}
	}

	// 4. VerifyJWSEAB strict header checks (missing kid, missing url, nonce present, jwk present, empty hmac key).
	hmacKey := []byte("0123456789abcdef0123456789abcdef")
	signCustomEAB := func(hdr JWSHeader) []byte {
		hb := mustMarshalTestJSON(t, hdr)
		pb := base64.RawURLEncoding.EncodeToString(hb)
		pl := base64.RawURLEncoding.EncodeToString(jwkJSON)
		m := hmac.New(sha256.New, hmacKey)
		m.Write([]byte(pb + "." + pl))
		return mustMarshalTestJSON(t, jwsBody{
			Protected: pb,
			Payload:   pl,
			Signature: base64.RawURLEncoding.EncodeToString(m.Sum(nil)),
		})
	}

	badEABHeaders := []struct {
		name string
		hdr  JWSHeader
	}{
		{"missing kid", JWSHeader{Alg: JWSAlgHS256, URL: "https://acme.example.net/new-acct"}},
		{"missing url", JWSHeader{Alg: JWSAlgHS256, KID: "kid-1"}},
		{"nonce present", JWSHeader{Alg: JWSAlgHS256, KID: "kid-1", URL: "https://acme.example.net/new-acct", Nonce: "bad"}},
		{"jwk present", JWSHeader{Alg: JWSAlgHS256, KID: "kid-1", URL: "https://acme.example.net/new-acct", JWK: jwkJSON}},
	}
	for _, tc := range badEABHeaders {
		if _, _, err := VerifyJWSEAB(signCustomEAB(tc.hdr), hmacKey); err == nil {
			t.Errorf("VerifyJWSEAB accepted %s", tc.name)
		}
	}
	validEAB := signCustomEAB(JWSHeader{Alg: JWSAlgHS256, KID: "kid-1", URL: "https://acme.example.net/new-acct"})
	if _, _, err := VerifyJWSEAB(validEAB, nil); err == nil {
		t.Error("VerifyJWSEAB accepted empty HMAC key")
	}
}
