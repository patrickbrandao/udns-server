package cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
)

// Supported JWS algorithm identifiers (RFC 7518, RFC 8037, RFC 9964).
const (
	JWSAlgES256   = "ES256"
	JWSAlgES384   = "ES384"
	JWSAlgRS256   = "RS256"
	JWSAlgEdDSA   = "EdDSA"
	JWSAlgMLDSA44 = "ML-DSA-44"
	JWSAlgMLDSA65 = "ML-DSA-65"
	JWSAlgMLDSA87 = "ML-DSA-87"
	JWSAlgHS256   = "HS256"
)

// JWSHeader represents the decoded protected header of a flattened JWS (RFC 7515 / RFC 8555 / RFC 9964).
type JWSHeader struct {
	Alg   string          `json:"alg"`
	JWK   json.RawMessage `json:"jwk,omitempty"`
	KID   string          `json:"kid,omitempty"`
	Nonce string          `json:"nonce,omitempty"`
	URL   string          `json:"url,omitempty"`
}

// Canonical JWK structs with fields in strict lexicographic order per RFC 7638 and RFC 9964.
type jwkEC struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwkRSA struct {
	E   string `json:"e"`
	Kty string `json:"kty"`
	N   string `json:"n"`
}

type jwkOKP struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
}

// jwkAKP represents an RFC 9964 Algorithm Key Pair JWK for ML-DSA-44, ML-DSA-65, ML-DSA-87.
// Lexicographic field order ("alg", "kty", "pub") is mandatory for RFC 7638 thumbprints.
type jwkAKP struct {
	Alg string `json:"alg"`
	Kty string `json:"kty"`
	Pub string `json:"pub"`
}

// JWSAlgorithmForKey returns the JWS "alg" identifier for key (ES256, ES384, RS256, EdDSA,
// ML-DSA-44, ML-DSA-65 or ML-DSA-87).
func JWSAlgorithmForKey(key *AsymmetricKey) (string, error) {
	if key == nil {
		return "", ErrInvalidKey
	}
	switch key.Algorithm {
	case AlgECDSAP256:
		return JWSAlgES256, nil
	case AlgECDSAP384:
		return JWSAlgES384, nil
	case AlgRSA2048, AlgRSA3072, AlgRSA4096:
		return JWSAlgRS256, nil
	case AlgEd25519:
		return JWSAlgEdDSA, nil
	case AlgMLDSA44:
		return JWSAlgMLDSA44, nil
	case AlgMLDSA65:
		return JWSAlgMLDSA65, nil
	case AlgMLDSA87:
		return JWSAlgMLDSA87, nil
	default:
		return "", fmt.Errorf("%w: algorithm %s is not supported for ACME JWS", ErrUnsupportedAlgorithm, key.Algorithm)
	}
}

// MarshalPublicJWK serializes key's public key as canonical RFC 7638 / RFC 9964 JWK JSON
// (fields in strict lexicographic order with no insignificant whitespace).
func MarshalPublicJWK(key *AsymmetricKey) ([]byte, error) {
	if key == nil {
		return nil, ErrInvalidKey
	}
	switch key.Algorithm {
	case AlgECDSAP256, AlgECDSAP384:
		raw, err := key.ecdsaKey.PublicKey.Bytes()
		if err != nil {
			return nil, err
		}
		coordLen := (len(raw) - 1) / 2
		crv := "P-256"
		if key.Algorithm == AlgECDSAP384 {
			crv = "P-384"
		}
		return json.Marshal(jwkEC{
			Crv: crv,
			Kty: "EC",
			X:   base64.RawURLEncoding.EncodeToString(raw[1 : 1+coordLen]),
			Y:   base64.RawURLEncoding.EncodeToString(raw[1+coordLen:]),
		})
	case AlgRSA2048, AlgRSA3072, AlgRSA4096:
		eBytes := big.NewInt(int64(key.rsaKey.E)).Bytes()
		return json.Marshal(jwkRSA{
			E:   base64.RawURLEncoding.EncodeToString(eBytes),
			Kty: "RSA",
			N:   base64.RawURLEncoding.EncodeToString(key.rsaKey.N.Bytes()),
		})
	case AlgEd25519:
		pub, ok := key.ed25519Key.Public().(ed25519.PublicKey)
		if !ok {
			return nil, ErrInvalidKey
		}
		return json.Marshal(jwkOKP{
			Crv: "Ed25519",
			Kty: "OKP",
			X:   base64.RawURLEncoding.EncodeToString(pub),
		})
	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		alg, _ := JWSAlgorithmForKey(key)
		return json.Marshal(jwkAKP{
			Alg: alg,
			Kty: "AKP",
			Pub: base64.RawURLEncoding.EncodeToString(key.mldsaPubBytes),
		})
	default:
		return nil, fmt.Errorf("%w: algorithm %s is not supported for JWK", ErrUnsupportedAlgorithm, key.Algorithm)
	}
}

// JWKThumbprint computes the RFC 7638 SHA-256 JWK thumbprint (base64url without padding)
// for any supported JWS key, including RFC 9964 ML-DSA AKP keys.
func JWKThumbprint(key *AsymmetricKey) (string, error) {
	canonical, err := MarshalPublicJWK(key)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// SignJWS constructs a flattened JWS (RFC 7515 / RFC 8555 §6.2 / RFC 9964) signed by key.
// When kid is empty, the canonical public JWK is embedded in the protected header.
// When payload is nil, produces an empty payload string (ACME POST-as-GET, RFC 8555 §6.3).
func SignJWS(key *AsymmetricKey, kid, nonce, reqURL string, payload []byte) ([]byte, error) {
	alg, err := JWSAlgorithmForKey(key)
	if err != nil {
		return nil, err
	}
	hdr := JWSHeader{
		Alg:   alg,
		Nonce: nonce,
		URL:   reqURL,
	}
	if kid != "" {
		hdr.KID = kid
	} else {
		jwkJSON, err := MarshalPublicJWK(key)
		if err != nil {
			return nil, err
		}
		hdr.JWK = jwkJSON
	}
	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	protectedB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := ""
	if payload != nil {
		payloadB64 = base64.RawURLEncoding.EncodeToString(payload)
	}
	signingInput := []byte(protectedB64 + "." + payloadB64)

	var sig []byte
	switch alg {
	case JWSAlgES256:
		digest := sha256.Sum256(signingInput)
		r, s, err := ecdsa.Sign(rand.Reader, key.ecdsaKey, digest[:])
		if err != nil {
			return nil, fmt.Errorf("cert: sign JWS ES256: %w", err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case JWSAlgES384:
		digest := sha512.Sum384(signingInput)
		r, s, err := ecdsa.Sign(rand.Reader, key.ecdsaKey, digest[:])
		if err != nil {
			return nil, fmt.Errorf("cert: sign JWS ES384: %w", err)
		}
		sig = make([]byte, 96)
		r.FillBytes(sig[:48])
		s.FillBytes(sig[48:])
	case JWSAlgRS256:
		digest := sha256.Sum256(signingInput)
		sig, err = rsa.SignPKCS1v15(rand.Reader, key.rsaKey, crypto.SHA256, digest[:])
		if err != nil {
			return nil, fmt.Errorf("cert: sign JWS RS256: %w", err)
		}
	case JWSAlgEdDSA:
		sig = ed25519.Sign(key.ed25519Key, signingInput)
	case JWSAlgMLDSA44, JWSAlgMLDSA65, JWSAlgMLDSA87:
		if key.mldsaKey != nil {
			sig, err = key.mldsaKey.Sign(rand.Reader, signingInput, nil)
		} else {
			sig, err = signMLDSAExpanded(key.Algorithm, key.mldsaExpanded, signingInput, nil)
		}
		if err != nil {
			return nil, fmt.Errorf("cert: sign JWS %s: %w", alg, err)
		}
	default:
		return nil, ErrUnsupportedAlgorithm
	}

	return json.Marshal(jwsBody{
		Protected: protectedB64,
		Payload:   payloadB64,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	})
}

// DecodeEABHMACKey decodes a base64url-encoded ACME External Account Binding HMAC key
// (accepting both unpadded RFC 4648 §5 base64url and padded base64url). Callers MUST
// clear() the returned slice after use (D-0064). Errors never echo the secret value.
func DecodeEABHMACKey(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, errors.New("cert: EAB HMAC key must not be empty")
	}
	for _, r := range encoded {
		if r <= ' ' || r == 0x7f {
			return nil, errors.New("cert: EAB HMAC key contains spaces or control characters")
		}
	}
	var (
		raw []byte
		err error
	)
	if strings.ContainsRune(encoded, '=') {
		raw, err = base64.URLEncoding.Strict().DecodeString(encoded)
	} else {
		raw, err = base64.RawURLEncoding.Strict().DecodeString(encoded)
	}
	if err != nil || len(raw) == 0 {
		clear(raw)
		return nil, errors.New("cert: invalid base64url EAB HMAC key")
	}
	return raw, nil
}

// SignJWSEABFromEncoded decodes a base64url-encoded EAB HMAC key, signs the EAB JWS,
// and zeroes the decoded key buffer before returning (D-0064).
func SignJWSEABFromEncoded(eabKID, eabHMACKeyEncoded string, accountKey *AsymmetricKey, newAccountURL string) ([]byte, error) {
	rawKey, err := DecodeEABHMACKey(eabHMACKeyEncoded)
	if err != nil {
		return nil, err
	}
	defer clear(rawKey)
	return SignJWSEAB(eabKID, rawKey, accountKey, newAccountURL)
}

// SignJWSEAB creates an ACME External Account Binding (RFC 8555 §7.3.4) flattened JWS
// signed with HS256 using eabHMACKey (base64url-decoded raw bytes) over accountKey's JWK.
func SignJWSEAB(eabKID string, eabHMACKey []byte, accountKey *AsymmetricKey, newAccountURL string) ([]byte, error) {
	if eabKID == "" || len(eabHMACKey) == 0 || newAccountURL == "" {
		return nil, errors.New("cert: EAB requires non-empty kid, hmac key and newAccount URL")
	}
	acctJWK, err := MarshalPublicJWK(accountKey)
	if err != nil {
		return nil, err
	}
	hdrJSON, err := json.Marshal(JWSHeader{
		Alg: JWSAlgHS256,
		KID: eabKID,
		URL: newAccountURL,
	})
	if err != nil {
		return nil, err
	}
	protectedB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(acctJWK)
	signingInput := []byte(protectedB64 + "." + payloadB64)

	mac := hmac.New(sha256.New, eabHMACKey)
	mac.Write(signingInput)
	sig := mac.Sum(nil)
	defer clear(sig)

	return json.Marshal(jwsBody{
		Protected: protectedB64,
		Payload:   payloadB64,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	})
}

// VerifyJWSEAB verifies an HS256 ACME EAB JWS against eabHMACKey.
func VerifyJWSEAB(jwsJSON, eabHMACKey []byte) (JWSHeader, []byte, error) {
	if len(eabHMACKey) == 0 {
		return JWSHeader{}, nil, errors.New("cert: EAB HMAC key must not be empty")
	}
	var body jwsBody
	if err := json.Unmarshal(jwsJSON, &body); err != nil {
		return JWSHeader{}, nil, errors.New("cert: invalid JWS JSON")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(body.Protected)
	if err != nil {
		return JWSHeader{}, nil, errors.New("cert: invalid JWS protected header")
	}
	var hdr JWSHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return JWSHeader{}, nil, errors.New("cert: invalid JWS header JSON")
	}
	if hdr.Alg != JWSAlgHS256 {
		return JWSHeader{}, nil, errors.New("cert: EAB JWS must use HS256")
	}
	if hdr.KID == "" || hdr.URL == "" {
		return JWSHeader{}, nil, errors.New("cert: EAB JWS requires non-empty kid and url")
	}
	if hdr.Nonce != "" || len(hdr.JWK) > 0 {
		return JWSHeader{}, nil, errors.New("cert: EAB JWS must not contain nonce or jwk")
	}
	sig, err := base64.RawURLEncoding.DecodeString(body.Signature)
	if err != nil {
		return JWSHeader{}, nil, errors.New("cert: invalid JWS signature encoding")
	}
	mac := hmac.New(sha256.New, eabHMACKey)
	mac.Write([]byte(body.Protected + "." + body.Payload))
	expected := mac.Sum(nil)
	defer clear(expected)
	if subtle.ConstantTimeCompare(sig, expected) != 1 {
		return JWSHeader{}, nil, errors.New("cert: EAB JWS HMAC verification failed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(body.Payload)
	if err != nil {
		return JWSHeader{}, nil, errors.New("cert: invalid JWS payload encoding")
	}
	return hdr, payload, nil
}

// VerifyJWS verifies a flattened JWS signed with ES256, ES384, RS256, EdDSA, ML-DSA-44,
// ML-DSA-65 or ML-DSA-87. If key is nil, verifies using the embedded "jwk" in the protected header.
func VerifyJWS(jwsJSON []byte, key *AsymmetricKey) (JWSHeader, []byte, error) {
	var body jwsBody
	if err := json.Unmarshal(jwsJSON, &body); err != nil {
		return JWSHeader{}, nil, errors.New("cert: invalid JWS JSON")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(body.Protected)
	if err != nil {
		return JWSHeader{}, nil, errors.New("cert: invalid JWS protected header")
	}
	var hdr JWSHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return JWSHeader{}, nil, errors.New("cert: invalid JWS header JSON")
	}
	if hdr.KID != "" && len(hdr.JWK) > 0 {
		return JWSHeader{}, nil, errors.New("cert: JWS protected header must not contain both kid and jwk")
	}
	sig, err := base64.RawURLEncoding.DecodeString(body.Signature)
	if err != nil {
		return JWSHeader{}, nil, errors.New("cert: invalid JWS signature encoding")
	}
	var payload []byte
	if body.Payload != "" {
		payload, err = base64.RawURLEncoding.DecodeString(body.Payload)
		if err != nil {
			return JWSHeader{}, nil, errors.New("cert: invalid JWS payload encoding")
		}
	}
	signingInput := []byte(body.Protected + "." + body.Payload)

	var jwkBytes []byte
	if key != nil {
		wantAlg, err := JWSAlgorithmForKey(key)
		if err != nil {
			return JWSHeader{}, nil, err
		}
		if hdr.Alg != wantAlg {
			return JWSHeader{}, nil, fmt.Errorf("cert: JWS alg %q does not match key algorithm %q", hdr.Alg, wantAlg)
		}
		jwkBytes, err = MarshalPublicJWK(key)
		if err != nil {
			return JWSHeader{}, nil, err
		}
	} else {
		if len(hdr.JWK) == 0 {
			return JWSHeader{}, nil, errors.New("cert: JWS verification requires key or embedded jwk")
		}
		jwkBytes = hdr.JWK
	}

	if err := verifyJWSSignatureWithJWK(hdr.Alg, jwkBytes, signingInput, sig); err != nil {
		return JWSHeader{}, nil, err
	}
	return hdr, payload, nil
}

func verifyJWSSignatureWithJWK(alg string, jwkBytes, signingInput, sig []byte) error {
	switch alg {
	case JWSAlgES256, JWSAlgES384:
		var j jwkEC
		if err := json.Unmarshal(jwkBytes, &j); err != nil || j.Kty != "EC" {
			return errors.New("cert: invalid EC JWK")
		}
		var (
			curve    elliptic.Curve
			coordLen int
			digest   []byte
		)
		if alg == JWSAlgES256 {
			if j.Crv != "P-256" {
				return errors.New("cert: ES256 requires P-256 curve")
			}
			curve, coordLen = elliptic.P256(), 32
			sum := sha256.Sum256(signingInput)
			digest = sum[:]
		} else {
			if j.Crv != "P-384" {
				return errors.New("cert: ES384 requires P-384 curve")
			}
			curve, coordLen = elliptic.P384(), 48
			sum := sha512.Sum384(signingInput)
			digest = sum[:]
		}
		if len(sig) != 2*coordLen {
			return errors.New("cert: invalid ECDSA JWS signature length")
		}
		xb, err1 := base64.RawURLEncoding.DecodeString(j.X)
		yb, err2 := base64.RawURLEncoding.DecodeString(j.Y)
		if err1 != nil || err2 != nil || len(xb) != coordLen || len(yb) != coordLen {
			return errors.New("cert: invalid EC JWK coordinates")
		}
		uncompressed := make([]byte, 1+2*coordLen)
		uncompressed[0] = 0x04
		copy(uncompressed[1:1+coordLen], xb)
		copy(uncompressed[1+coordLen:], yb)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return errors.New("cert: invalid EC JWK point")
		}
		r := new(big.Int).SetBytes(sig[:coordLen])
		s := new(big.Int).SetBytes(sig[coordLen:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return errors.New("cert: ECDSA JWS signature invalid")
		}
		return nil

	case JWSAlgRS256:
		var j jwkRSA
		if err := json.Unmarshal(jwkBytes, &j); err != nil || j.Kty != "RSA" {
			return errors.New("cert: invalid RSA JWK")
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(j.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(j.E)
		if err1 != nil || err2 != nil || len(nb) == 0 || len(eb) == 0 || len(eb) > 4 {
			return errors.New("cert: invalid RSA JWK parameters")
		}
		nBig := new(big.Int).SetBytes(nb)
		eBig := new(big.Int).SetBytes(eb)
		if nBig.BitLen() < 2048 || !eBig.IsInt64() || eBig.Int64() < 3 || eBig.Int64() > math.MaxInt32 || eBig.Bit(0) == 0 {
			return errors.New("cert: invalid RSA JWK key strength or exponent")
		}
		pub := &rsa.PublicKey{N: nBig, E: int(eBig.Int64())}
		digest := sha256.Sum256(signingInput)
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("cert: RS256 JWS signature invalid")
		}
		return nil

	case JWSAlgEdDSA:
		var j jwkOKP
		if err := json.Unmarshal(jwkBytes, &j); err != nil || j.Kty != "OKP" || j.Crv != "Ed25519" {
			return errors.New("cert: invalid OKP JWK")
		}
		xb, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return errors.New("cert: invalid Ed25519 JWK")
		}
		if !ed25519.Verify(ed25519.PublicKey(xb), signingInput, sig) {
			return errors.New("cert: EdDSA JWS signature invalid")
		}
		return nil

	case JWSAlgMLDSA44, JWSAlgMLDSA65, JWSAlgMLDSA87:
		var j jwkAKP
		if err := json.Unmarshal(jwkBytes, &j); err != nil || j.Kty != "AKP" || j.Alg != alg {
			return errors.New("cert: invalid RFC 9964 AKP JWK")
		}
		pubBytes, err := base64.RawURLEncoding.DecodeString(j.Pub)
		if err != nil {
			return errors.New("cert: invalid AKP JWK public key encoding")
		}
		var params mldsa.Parameters
		switch alg {
		case JWSAlgMLDSA44:
			params = mldsa.MLDSA44()
		case JWSAlgMLDSA65:
			params = mldsa.MLDSA65()
		case JWSAlgMLDSA87:
			params = mldsa.MLDSA87()
		}
		pk, err := mldsa.NewPublicKey(params, pubBytes)
		if err != nil {
			return errors.New("cert: invalid ML-DSA public key in AKP JWK")
		}
		if err := mldsa.Verify(pk, signingInput, sig, nil); err != nil {
			return fmt.Errorf("cert: %s JWS signature invalid", alg)
		}
		return nil

	default:
		return fmt.Errorf("%w: unsupported JWS alg %q", ErrUnsupportedAlgorithm, alg)
	}
}
