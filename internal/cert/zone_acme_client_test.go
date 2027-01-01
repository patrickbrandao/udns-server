package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeMultiProviderACME is a configurable TLS test CA implementing RFC 8555, RFC 9773 (ARI),
// RFC 9964 (JWS ML-DSA), EAB HS256, ACME Profiles, preferred_chain alternates, and provider quirks.
type fakeMultiProviderACME struct {
	t      *testing.T
	server *httptest.Server

	mu                    sync.Mutex
	caKey                 *ecdsa.PrivateKey
	caCert                *x509.Certificate
	altCAKey              *ecdsa.PrivateKey
	altCACert             *x509.Certificate
	validNonces           map[string]bool
	nonceSeq              int
	accountJWK            map[string][]byte
	eabHMACKey            []byte
	requireEAB            bool
	metaExternalRequired  bool
	nonceStatusCode       int // 200 or 204
	forceBadNonceCount    int
	force502Count         int
	force504Count         int
	keyChangeStatus       int // 200 or 501
	keyChangeCalls        atomic.Int32
	replacesErrorStatus   int    // e.g. 401
	replacesErrorType     string // e.g. alreadyReplaced
	lastOrderPayload      map[string]any
	lastDirQuery          string
	lastAccountEABSeen    bool
	lastRevokeUsedLeafKey bool
	revokeRejectAccount   bool
	revokeAlreadyRevoked  bool
	rateLimitBody         string
	rateLimitRetryAfter   string
	preValidatedOrder     bool
	ariURL                string
	dirExtraKey           bool
	certDERs              map[string][]byte
	altCertDERs           map[string][]byte
	lastOrderID           int
	orders                map[string]*fakeOrderState
}

type fakeOrderState struct {
	status      string
	identifiers []ACMEIdentifier
	finalizeURL string
	certURL     string
	altCertURL  string
	certPEM     []byte
	altCertPEM  []byte
}

func writeZoneTestJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encode test JSON: %v", err)
	}
}

func newFakeMultiProviderACME(t *testing.T) *fakeMultiProviderACME {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Default Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{1, 2, 3, 4, 5, 6, 7, 8},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	altCAKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	altTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "ISRG Root X2 Preferred"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{9, 10, 11, 12, 13, 14, 15, 16},
	}
	altDER, err := x509.CreateCertificate(rand.Reader, altTmpl, altTmpl, &altCAKey.PublicKey, altCAKey)
	if err != nil {
		t.Fatal(err)
	}
	altCert, err := x509.ParseCertificate(altDER)
	if err != nil {
		t.Fatal(err)
	}

	f := &fakeMultiProviderACME{
		t:               t,
		caKey:           caKey,
		caCert:          caCert,
		altCAKey:        altCAKey,
		altCACert:       altCert,
		validNonces:     make(map[string]bool),
		accountJWK:      make(map[string][]byte),
		nonceStatusCode: http.StatusNoContent,
		keyChangeStatus: http.StatusOK,
		dirExtraKey:     true,
		certDERs:        make(map[string][]byte),
		altCertDERs:     make(map[string][]byte),
		orders:          make(map[string]*fakeOrderState),
	}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeMultiProviderACME) nextNonceLocked() string {
	f.nonceSeq++
	n := base64.RawURLEncoding.EncodeToString([]byte("nonce-" + time.Now().Format("150405.000") + "-" + big.NewInt(int64(f.nonceSeq)).String()))
	f.validNonces[n] = true
	return n
}

func (f *fakeMultiProviderACME) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	if f.force502Count > 0 && r.URL.Path != "/directory" {
		f.force502Count--
		f.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html><body><h1>502 Bad Gateway</h1>nginx</body></html>"))
		return
	}
	if f.force504Count > 0 && r.URL.Path != "/directory" {
		f.force504Count--
		f.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusGatewayTimeout)
		_, _ = w.Write([]byte("<html><body><h1>504 Gateway Time-out</h1>nginx</body></html>"))
		return
	}
	f.mu.Unlock()

	switch {
	case r.URL.Path == "/directory":
		f.handleDirectory(w, r)
	case r.URL.Path == "/new-nonce":
		f.handleNewNonce(w, r)
	case r.URL.Path == "/new-account":
		f.handleNewAccount(w, r)
	case r.URL.Path == "/new-order":
		f.handleNewOrder(w, r)
	case r.URL.Path == "/key-change":
		f.handleKeyChange(w, r)
	case r.URL.Path == "/revoke-cert":
		f.handleRevokeCert(w, r)
	case strings.HasPrefix(r.URL.Path, "/order/"):
		f.handleOrder(w, r)
	case strings.HasPrefix(r.URL.Path, "/finalize/"):
		f.handleFinalize(w, r)
	case strings.HasPrefix(r.URL.Path, "/cert/"):
		f.handleCert(w, r)
	case strings.HasPrefix(r.URL.Path, "/alt-cert/"):
		f.handleAltCert(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeMultiProviderACME) handleDirectory(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.lastDirQuery = r.URL.RawQuery
	dir := map[string]any{
		"newNonce":   f.server.URL + "/new-nonce",
		"newAccount": f.server.URL + "/new-account",
		"newOrder":   f.server.URL + "/new-order",
		"keyChange":  f.server.URL + "/key-change",
		"revokeCert": f.server.URL + "/revoke-cert",
		"meta": map[string]any{
			"caaIdentities":           []string{"test-ca.example"},
			"externalAccountRequired": f.metaExternalRequired,
			"profiles": map[string]string{
				"classic":    "https://example.test/profiles/classic",
				"shortlived": "https://example.test/profiles/shortlived",
			},
			"unknownExtension": map[string]any{"foo": "bar"},
		},
	}
	if f.ariURL != "" {
		dir["renewalInfo"] = f.ariURL
	}
	if f.dirExtraKey {
		dir["randomBoulderKey123"] = "https://community.letsencrypt.org/t/adding-random-entries-to-the-directory"
	}
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	writeZoneTestJSON(f.t, w, dir)
}

func (f *fakeMultiProviderACME) handleNewNonce(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	nonce := f.nextNonceLocked()
	code := f.nonceStatusCode
	f.mu.Unlock()
	w.Header().Set("Replay-Nonce", nonce)
	w.WriteHeader(code)
}

func (f *fakeMultiProviderACME) verifyRequestJWS(w http.ResponseWriter, r *http.Request) (JWSHeader, []byte, bool) {
	var raw bytes.Buffer
	_, _ = raw.ReadFrom(r.Body)

	// Parse header to see kid/jwk and nonce.
	var body jwsBody
	if err := json.Unmarshal(raw.Bytes(), &body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return JWSHeader{}, nil, false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(body.Protected)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return JWSHeader{}, nil, false
	}
	var hdr JWSHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return JWSHeader{}, nil, false
	}

	f.mu.Lock()
	nextNonce := f.nextNonceLocked()
	w.Header().Set("Replay-Nonce", nextNonce)

	if f.forceBadNonceCount > 0 {
		f.forceBadNonceCount--
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		writeZoneTestJSON(f.t, w, map[string]any{
			"type":   acmeErrorBadNonce,
			"detail": "JWS has an invalid anti-replay nonce",
			"status": 400,
		})
		return JWSHeader{}, nil, false
	}
	if !f.validNonces[hdr.Nonce] {
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		writeZoneTestJSON(f.t, w, map[string]any{
			"type":   acmeErrorBadNonce,
			"detail": "unknown nonce",
			"status": 400,
		})
		return JWSHeader{}, nil, false
	}
	delete(f.validNonces, hdr.Nonce)

	var jwkBytes []byte
	if hdr.KID != "" {
		jwkBytes = f.accountJWK[hdr.KID]
	} else {
		jwkBytes = hdr.JWK
	}
	f.mu.Unlock()

	if len(jwkBytes) == 0 {
		w.WriteHeader(http.StatusUnauthorized)
		return JWSHeader{}, nil, false
	}

	sig, err := base64.RawURLEncoding.DecodeString(body.Signature)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return JWSHeader{}, nil, false
	}
	if err := verifyJWSSignatureWithJWK(hdr.Alg, jwkBytes, []byte(body.Protected+"."+body.Payload), sig); err != nil {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		writeZoneTestJSON(f.t, w, map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": err.Error(), "status": 403})
		return JWSHeader{}, nil, false
	}

	var payload []byte
	if body.Payload != "" {
		payload, err = base64.RawURLEncoding.DecodeString(body.Payload)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return JWSHeader{}, nil, false
		}
	}
	return hdr, payload, true
}

func (f *fakeMultiProviderACME) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	hdr, payload, ok := f.verifyRequestJWS(w, r)
	if !ok {
		return
	}
	var req struct {
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	_ = json.Unmarshal(payload, &req)

	f.mu.Lock()
	eabKey := f.eabHMACKey
	reqEAB := f.requireEAB
	f.lastAccountEABSeen = len(req.ExternalAccountBinding) > 0
	f.mu.Unlock()

	if reqEAB && len(req.ExternalAccountBinding) == 0 {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		writeZoneTestJSON(f.t, w, map[string]any{"type": "urn:ietf:params:acme:error:externalAccountRequired", "detail": "EAB required", "status": 403})
		return
	}
	if len(req.ExternalAccountBinding) > 0 && len(eabKey) > 0 {
		_, eabPayload, err := VerifyJWSEAB(req.ExternalAccountBinding, eabKey)
		if err != nil || !bytes.Equal(eabPayload, hdr.JWK) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			writeZoneTestJSON(f.t, w, map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "invalid EAB", "status": 403})
			return
		}
	}

	accURL := f.server.URL + "/acct/1"
	f.mu.Lock()
	f.accountJWK[accURL] = bytes.Clone(hdr.JWK)
	f.mu.Unlock()

	// Intentionally omit "orders" field to test GTS/SSL.com compatibility.
	w.Header().Set("Location", accURL)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	writeZoneTestJSON(f.t, w, map[string]any{"status": "valid"})
}

func (f *fakeMultiProviderACME) handleKeyChange(w http.ResponseWriter, r *http.Request) {
	f.keyChangeCalls.Add(1)
	hdr, payload, ok := f.verifyRequestJWS(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	status := f.keyChangeStatus
	f.mu.Unlock()

	if status == http.StatusNotImplemented {
		// Reproduce step-ca Issue #2906 (HTTP 501 with misleading type).
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotImplemented)
		writeZoneTestJSON(f.t, w, map[string]any{
			"type":   "urn:ietf:params:acme:error:rejectedIdentifier",
			"detail": "keyChange is not implemented",
			"status": 501,
		})
		return
	}

	// Verify nested inner JWS signed by new key with NO nonce.
	innerHdr, innerPayload, err := VerifyJWS(payload, nil)
	if err != nil || innerHdr.Nonce != "" || len(innerHdr.JWK) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var inner struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}
	if err := json.Unmarshal(innerPayload, &inner); err != nil || inner.Account != hdr.KID {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	f.mu.Lock()
	f.accountJWK[hdr.KID] = bytes.Clone(innerHdr.JWK)
	f.mu.Unlock()
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"valid"}`))
}

func (f *fakeMultiProviderACME) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	_, payload, ok := f.verifyRequestJWS(w, r)
	if !ok {
		return
	}

	f.mu.Lock()
	if f.rateLimitBody != "" {
		body := f.rateLimitBody
		ra := f.rateLimitRetryAfter
		f.mu.Unlock()
		if ra != "" {
			w.Header().Set("Retry-After", ra)
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(body))
		return
	}
	var parsed map[string]any
	_ = json.Unmarshal(payload, &parsed)
	f.lastOrderPayload = parsed

	if rep, hasRep := parsed["replaces"].(string); hasRep && rep != "" && f.replacesErrorStatus != 0 {
		st := f.replacesErrorStatus
		tp := f.replacesErrorType
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(st)
		writeZoneTestJSON(f.t, w, map[string]any{"type": tp, "detail": "replaces rejected", "status": st})
		return
	}

	f.lastOrderID++
	id := big.NewInt(int64(f.lastOrderID)).String()
	var req struct {
		Identifiers []ACMEIdentifier `json:"identifiers"`
		Profile     string           `json:"profile"`
	}
	_ = json.Unmarshal(payload, &req)
	status := "pending"
	if f.preValidatedOrder {
		status = "ready"
	}
	ord := &fakeOrderState{
		status:      status,
		identifiers: req.Identifiers,
		finalizeURL: f.server.URL + "/finalize/" + id,
		certURL:     f.server.URL + "/cert/" + id,
		altCertURL:  f.server.URL + "/alt-cert/" + id,
	}
	f.orders[id] = ord
	f.mu.Unlock()

	w.Header().Set("Location", f.server.URL+"/order/"+id)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	writeZoneTestJSON(f.t, w, ACMEOrder{
		Status:      ord.status,
		Identifiers: ord.identifiers,
		Finalize:    ord.finalizeURL,
		Profile:     req.Profile,
	})
}

func (f *fakeMultiProviderACME) handleOrder(w http.ResponseWriter, r *http.Request) {
	_, _, ok := f.verifyRequestJWS(w, r)
	if !ok {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/order/")
	f.mu.Lock()
	ord := f.orders[id]
	f.mu.Unlock()
	if ord == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	writeZoneTestJSON(f.t, w, ACMEOrder{
		Status:      ord.status,
		Identifiers: ord.identifiers,
		Finalize:    ord.finalizeURL,
		Certificate: ord.certURL,
	})
}

func (f *fakeMultiProviderACME) handleFinalize(w http.ResponseWriter, r *http.Request) {
	_, payload, ok := f.verifyRequestJWS(w, r)
	if !ok {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/finalize/")
	var req struct {
		CSR string `json:"csr"`
	}
	_ = json.Unmarshal(payload, &req)
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	makeLeaf := func(issuerCert *x509.Certificate, issuerKey *ecdsa.PrivateKey, serial int64) []byte {
		tmpl := &x509.Certificate{
			SerialNumber:   big.NewInt(serial),
			Subject:        pkix.Name{CommonName: csr.DNSNames[0]},
			DNSNames:       csr.DNSNames,
			NotBefore:      time.Now().Add(-time.Minute),
			NotAfter:       time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			AuthorityKeyId: issuerCert.SubjectKeyId,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, csr.PublicKey, issuerKey)
		if err != nil {
			f.t.Fatal(err)
		}
		return append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerCert.Raw})...,
		)
	}

	f.mu.Lock()
	ord := f.orders[id]
	ord.certPEM = makeLeaf(f.caCert, f.caKey, 100+int64(f.lastOrderID))
	ord.altCertPEM = makeLeaf(f.altCACert, f.altCAKey, 200+int64(f.lastOrderID))
	ord.status = "valid"
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	writeZoneTestJSON(f.t, w, ACMEOrder{
		Status:      "valid",
		Identifiers: ord.identifiers,
		Finalize:    ord.finalizeURL,
		Certificate: ord.certURL,
	})
}

func (f *fakeMultiProviderACME) handleCert(w http.ResponseWriter, r *http.Request) {
	_, _, ok := f.verifyRequestJWS(w, r)
	if !ok {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/cert/")
	f.mu.Lock()
	ord := f.orders[id]
	f.mu.Unlock()
	if ord == nil {
		http.NotFound(w, r)
		return
	}
	// Include both a malicious cross-origin alternate (must be ignored) and a valid same-origin alternate.
	w.Header().Add("Link", `<https://evil.example.invalid/alt>;rel="alternate"`)
	w.Header().Add("Link", `<`+ord.altCertURL+`>;rel="alternate"`)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	_, _ = w.Write(ord.certPEM)
}

func (f *fakeMultiProviderACME) handleAltCert(w http.ResponseWriter, r *http.Request) {
	_, _, ok := f.verifyRequestJWS(w, r)
	if !ok {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/alt-cert/")
	f.mu.Lock()
	ord := f.orders[id]
	f.mu.Unlock()
	if ord == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	_, _ = w.Write(ord.altCertPEM)
}

func (f *fakeMultiProviderACME) handleRevokeCert(w http.ResponseWriter, r *http.Request) {
	hdr, _, ok := f.verifyRequestJWS(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	rejectAcct := f.revokeRejectAccount
	alreadyRevoked := f.revokeAlreadyRevoked
	usedLeaf := hdr.KID == "" && len(hdr.JWK) > 0
	f.lastRevokeUsedLeafKey = usedLeaf
	f.mu.Unlock()

	if alreadyRevoked {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		writeZoneTestJSON(f.t, w, map[string]any{"type": acmeErrorAlreadyRevoked, "detail": "already revoked", "status": 400})
		return
	}
	if rejectAcct && !usedLeaf {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		writeZoneTestJSON(f.t, w, map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "account key revoke not allowed (SSL.com)", "status": 403})
		return
	}
	w.WriteHeader(http.StatusOK)
}

func TestZoneACMEClientMultiAlgJWSAndEABWithMetaFalse(t *testing.T) {
	ca := newFakeMultiProviderACME(t)
	eabRaw := []byte("super-secret-eab-hmac-key-32-bytes!!")
	eabB64 := base64.RawURLEncoding.EncodeToString(eabRaw)
	ca.eabHMACKey = eabRaw
	ca.requireEAB = true
	ca.metaExternalRequired = false // SSL.com quirk: meta says false, but EAB is required!
	ca.nonceStatusCode = http.StatusOK

	algs := []AsymmetricAlgorithm{
		AlgECDSAP256,
		AlgECDSAP384,
		AlgRSA2048,
		AlgEd25519,
		AlgMLDSA44,
		AlgMLDSA65,
		AlgMLDSA87,
	}

	for _, alg := range algs {
		t.Run(string(alg), func(t *testing.T) {
			client, err := NewZoneACMEClient(ZoneACMEClientConfig{
				DirectoryURL:         ca.server.URL + "/directory?chain_attributes=ecc&action=enroll",
				HTTPClient:           ca.server.Client(),
				TransientBaseBackoff: time.Millisecond,
			})
			if err != nil {
				t.Fatalf("NewZoneACMEClient: %v", err)
			}
			dir, err := client.FetchDirectory(context.Background())
			if err != nil {
				t.Fatalf("FetchDirectory: %v", err)
			}
			if ca.lastDirQuery != "chain_attributes=ecc&action=enroll" {
				t.Fatalf("directory query string lost: got %q", ca.lastDirQuery)
			}
			if dir.Meta.ExternalAccountRequired {
				t.Fatalf("expected meta.externalAccountRequired == false")
			}

			key, err := GenerateAsymmetricKey(alg, GenerateKeyOptions{})
			if err != nil {
				t.Fatalf("GenerateAsymmetricKey(%s): %v", alg, err)
			}
			defer key.Clear()

			res, err := client.RegisterAccount(context.Background(), dir, RegisterAccountRequest{
				AccountKey:           key,
				Email:                "ops@example.com",
				TermsOfServiceAgreed: true,
				EABKID:               "sslcom-kid-1",
				EABHMACKey:           eabB64,
			})
			if err != nil {
				t.Fatalf("RegisterAccount(%s): %v", alg, err)
			}
			if res.AccountURL == "" || !ca.lastAccountEABSeen {
				t.Fatalf("account=%q eabSeen=%v", res.AccountURL, ca.lastAccountEABSeen)
			}
		})
	}
}

func TestZoneACMEClientBadNonceAndTransient502504Retry(t *testing.T) {
	ca := newFakeMultiProviderACME(t)
	ca.nonceStatusCode = http.StatusNoContent
	ca.forceBadNonceCount = 2
	ca.force502Count = 1
	ca.force504Count = 1

	client, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL:         ca.server.URL + "/directory",
		HTTPClient:           ca.server.Client(),
		MaxTransientRetries:  3,
		TransientBaseBackoff: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := client.FetchDirectory(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	accKey, err := GenerateAsymmetricKey(AlgECDSAP384, GenerateKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer accKey.Clear()

	res, err := client.RegisterAccount(context.Background(), dir, RegisterAccountRequest{
		AccountKey:           accKey,
		TermsOfServiceAgreed: true,
	})
	if err != nil {
		t.Fatalf("expected recovery from badNonce + 502 + 504, got: %v", err)
	}
	if res.AccountURL == "" {
		t.Fatal("empty account URL")
	}

	// Exhausting badNonce retries (> 3) must return ACMEProblemError.
	ca.mu.Lock()
	ca.forceBadNonceCount = 5
	ca.mu.Unlock()
	if _, _, _, err := client.CreateOrder(context.Background(), dir, accKey, res.AccountURL, NewOrderRequest{Identifiers: []string{"example.com"}}); err == nil {
		t.Fatal("expected error after exhausting badNonce retries")
	}
}

func TestZoneACMEClientOrderProfileReplacesFallbackAnd429Preservation(t *testing.T) {
	ca := newFakeMultiProviderACME(t)
	client, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL: ca.server.URL + "/directory",
		HTTPClient:   ca.server.Client(),
		Now:          func() time.Time { return time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := client.FetchDirectory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	accKey, _ := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	defer accKey.Clear()
	acct, err := client.RegisterAccount(context.Background(), dir, RegisterAccountRequest{AccountKey: accKey, TermsOfServiceAgreed: true})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Replaces rejected with 401 -> clean fallback without replaces, preserving profile and omitting zero notBefore/notAfter.
	ca.mu.Lock()
	ca.replacesErrorStatus = http.StatusUnauthorized
	ca.replacesErrorType = "urn:ietf:params:acme:error:unauthorized"
	ca.mu.Unlock()

	zeroTime := time.Time{}
	orderURL, ord, _, err := client.CreateOrder(context.Background(), dir, accKey, acct.AccountURL, NewOrderRequest{
		Identifiers: []string{"example.com", "*.example.com"},
		Profile:     "shortlived",
		Replaces:    "abc.def",
		NotBefore:   &zeroTime,
	})
	if err != nil {
		t.Fatalf("CreateOrder with replaces 401 fallback failed: %v", err)
	}
	if orderURL == "" || ord.Profile != "shortlived" {
		t.Fatalf("unexpected order: url=%q profile=%q", orderURL, ord.Profile)
	}
	if _, hasRep := ca.lastOrderPayload["replaces"]; hasRep {
		t.Fatal("fallback order must not send replaces")
	}
	if _, hasNB := ca.lastOrderPayload["notBefore"]; hasNB {
		t.Fatal("order must not serialize zero-value notBefore")
	}

	// 2. Replaces rejected with alreadyReplaced -> clean fallback too.
	ca.mu.Lock()
	ca.replacesErrorStatus = http.StatusConflict
	ca.replacesErrorType = acmeErrorAlreadyReplaced
	ca.mu.Unlock()
	if _, _, _, err := client.CreateOrder(context.Background(), dir, accKey, acct.AccountURL, NewOrderRequest{
		Identifiers: []string{"example.com"},
		Replaces:    "old.serial",
	}); err != nil {
		t.Fatalf("CreateOrder alreadyReplaced fallback failed: %v", err)
	}

	// 3. HTTP 429 preserves Let's Encrypt JWT unpause link and full Retry-After duration without sleeping.
	unpauseURL := "https://letsencrypt.org/unpause?jwt=eyJhbGciOiJFUzI1NiJ9.payload.sig"
	ca.mu.Lock()
	ca.replacesErrorStatus = 0
	ca.rateLimitBody = `{"type":"urn:ietf:params:acme:error:rateLimited","detail":"Account paused; unpause at ` + unpauseURL + `","status":429}`
	ca.rateLimitRetryAfter = "3600"
	ca.mu.Unlock()

	start := time.Now()
	_, _, _, err = client.CreateOrder(context.Background(), dir, accKey, acct.AccountURL, NewOrderRequest{Identifiers: []string{"example.com"}})
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("client slept on Retry-After: %s", elapsed)
	}
	if !errors.Is(err, ErrACMERateLimited) {
		t.Fatalf("expected ErrACMERateLimited, got %v", err)
	}
	if !strings.Contains(err.Error(), unpauseURL) {
		t.Fatalf("429 error lost unpause link: %v", err)
	}
	if ra, ok := ExtractRetryAfter(err); !ok || ra != time.Hour {
		t.Fatalf("ExtractRetryAfter = (%s, %v), want (1h, true)", ra, ok)
	}

	// Also test HTTP-date Retry-After format.
	ca.mu.Lock()
	ca.rateLimitRetryAfter = "Thu, 31 Dec 2026 12:30:00 GMT"
	ca.mu.Unlock()
	_, _, _, err = client.CreateOrder(context.Background(), dir, accKey, acct.AccountURL, NewOrderRequest{Identifiers: []string{"example.com"}})
	if ra, ok := ExtractRetryAfter(err); !ok || ra != 30*time.Minute {
		t.Fatalf("HTTP-date Retry-After = (%s, %v), want (30m, true)", ra, ok)
	}
}

func TestZoneACMEClientKeyChangeAndHTTP501NoRetry(t *testing.T) {
	ca := newFakeMultiProviderACME(t)
	client, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL: ca.server.URL + "/directory",
		HTTPClient:   ca.server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := client.FetchDirectory(context.Background())
	oldKey, _ := GenerateAsymmetricKey(AlgECDSAP384, GenerateKeyOptions{})
	defer oldKey.Clear()
	newKey, _ := GenerateAsymmetricKey(AlgMLDSA65, GenerateKeyOptions{})
	defer newKey.Clear()

	acct, err := client.RegisterAccount(context.Background(), dir, RegisterAccountRequest{AccountKey: oldKey, TermsOfServiceAgreed: true})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Successful classical ECDSA P-384 -> PQC ML-DSA-65 account rollover!
	if err := client.KeyChange(context.Background(), dir, oldKey, newKey, acct.AccountURL); err != nil {
		t.Fatalf("KeyChange ECDSA->ML-DSA-65 failed: %v", err)
	}
	// Verify new ML-DSA-65 key is now accepted by the server!
	if _, _, _, err := client.CreateOrder(context.Background(), dir, newKey, acct.AccountURL, NewOrderRequest{Identifiers: []string{"example.com"}}); err != nil {
		t.Fatalf("order with rolled ML-DSA-65 account key failed: %v", err)
	}

	// 2. HTTP 501 (step-ca #2906) returns ErrACMEKeyChangeNotSupported immediately with ZERO retries.
	ca.keyChangeCalls.Store(0)
	ca.mu.Lock()
	ca.keyChangeStatus = http.StatusNotImplemented
	ca.mu.Unlock()

	thirdKey, _ := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	defer thirdKey.Clear()
	err = client.KeyChange(context.Background(), dir, newKey, thirdKey, acct.AccountURL)
	if !errors.Is(err, ErrACMEKeyChangeNotSupported) {
		t.Fatalf("expected ErrACMEKeyChangeNotSupported, got %v", err)
	}
	if calls := ca.keyChangeCalls.Load(); calls != 1 {
		t.Fatalf("HTTP 501 keyChange must not retry, got %d calls", calls)
	}
}

func TestZoneACMEClientPreferredChainAndRevokeFallback(t *testing.T) {
	ca := newFakeMultiProviderACME(t)
	ca.preValidatedOrder = true

	client, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL: ca.server.URL + "/directory",
		HTTPClient:   ca.server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := client.FetchDirectory(context.Background())
	accKey, _ := GenerateAsymmetricKey(AlgECDSAP384, GenerateKeyOptions{})
	defer accKey.Clear()
	acct, _ := client.RegisterAccount(context.Background(), dir, RegisterAccountRequest{AccountKey: accKey, TermsOfServiceAgreed: true})

	_, ord, _, err := client.CreateOrder(context.Background(), dir, accKey, acct.AccountURL, NewOrderRequest{Identifiers: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if ord.Status != "ready" {
		t.Fatalf("expected pre-validated ready order, got %q", ord.Status)
	}

	leafKey, _ := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	defer leafKey.Clear()
	csrDER, err := CreateAsymmetricCSR(leafKey, CSRRequest{DNSNames: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	ord, _, err = client.FinalizeOrder(context.Background(), dir, accKey, acct.AccountURL, ord.Finalize, csrDER)
	if err != nil {
		t.Fatal(err)
	}

	// Download selecting preferred alternate chain ("ISRG Root X2").
	altPEM, err := client.DownloadCertificate(context.Background(), dir, accKey, acct.AccountURL, ord.Certificate, "ISRG Root X2")
	if err != nil {
		t.Fatalf("DownloadCertificate preferred_chain: %v", err)
	}
	if !chainMatchesPreferred(altPEM, "ISRG Root X2") {
		t.Fatalf("expected alternate chain matching ISRG Root X2")
	}

	// Revoke with account key rejected (SSL.com quirk) -> falls back to leaf private key!
	blk, _ := pem.Decode(altPEM)
	ca.mu.Lock()
	ca.revokeRejectAccount = true
	ca.mu.Unlock()
	if err := client.RevokeCert(context.Background(), dir, accKey, acct.AccountURL, blk.Bytes, leafKey, RevocationKeyCompromise); err != nil {
		t.Fatalf("RevokeCert leaf fallback failed: %v", err)
	}
	if !ca.lastRevokeUsedLeafKey {
		t.Fatal("expected RevokeCert to fall back to leaf certificate private key")
	}

	// alreadyRevoked treated as idempotent success.
	ca.mu.Lock()
	ca.revokeAlreadyRevoked = true
	ca.mu.Unlock()
	if err := client.RevokeCert(context.Background(), dir, accKey, acct.AccountURL, blk.Bytes, leafKey, RevocationSuperseded); err != nil {
		t.Fatalf("RevokeCert alreadyRevoked should succeed, got %v", err)
	}
}

func TestZoneACMEClientARIDistinctOriginAntiSSRFAndBestEffort(t *testing.T) {
	// Distinct HTTPS server for ARI (simulating ZeroSSL ari.trust-provider.com).
	var ariStatus atomic.Int32
	ariStatus.Store(http.StatusOK)
	ariServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		st := int(ariStatus.Load())
		if st != http.StatusOK {
			w.Header().Set("Retry-After", "600")
			w.WriteHeader(st)
			_, _ = w.Write([]byte(`{"message":"MissingAuthenticationTokenException"}`))
			return
		}
		w.Header().Set("Retry-After", "3600")
		w.Header().Set("Content-Type", "application/json")
		writeZoneTestJSON(t, w, map[string]any{
			"suggestedWindow": map[string]string{
				"start": "2027-01-10T00:00:00Z",
				"end":   "2027-01-12T00:00:00Z",
			},
			"explanationURL": "https://example.test/ari-help",
		})
	}))
	defer ariServer.Close()

	ca := newFakeMultiProviderACME(t)
	ca.ariURL = ariServer.URL + "/renewalInfo"

	// Build a combined CA pool trusting both test TLS servers via ca_bundle_file!
	caBundlePath := filepath.Join(t.TempDir(), "ca-bundle.pem")
	bundlePEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.server.Certificate().Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ariServer.Certificate().Raw})...,
	)
	if err := os.WriteFile(caBundlePath, bundlePEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Production mode (AllowPrivateARIHosts: false) refuses loopback ARI host (anti-SSRF), non-fatally.
	prodClient, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL:         ca.server.URL + "/directory",
		CABundleFile:         caBundlePath,
		AllowPrivateARIHosts: false,
	})
	if err != nil {
		t.Fatalf("NewZoneACMEClient with ca_bundle_file: %v", err)
	}
	dir, err := prodClient.FetchDirectory(context.Background())
	if err != nil {
		t.Fatalf("FetchDirectory via ca_bundle_file: %v", err)
	}
	if info, _, err := prodClient.FetchRenewalInfo(context.Background(), dir, "abc.def"); err != nil || info != nil {
		t.Fatalf("anti-SSRF should block loopback ARI silently: info=%+v err=%v", info, err)
	}

	// 2. Test mode (AllowPrivateARIHosts: true) allows distinct HTTPS ARI origin.
	testClient, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL:         ca.server.URL + "/directory",
		CABundleFile:         caBundlePath,
		AllowPrivateARIHosts: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	info, ra, err := testClient.FetchRenewalInfo(context.Background(), dir, "abc.def")
	if err != nil || info == nil {
		t.Fatalf("FetchRenewalInfo expected valid window, got info=%+v err=%v", info, err)
	}
	if ra != time.Hour || info.ExplanationURL != "https://example.test/ari-help" {
		t.Fatalf("unexpected ARI response: ra=%s info=%+v", ra, info)
	}

	// 3. Best-effort non-fatal on 401/403 (SSL.com AWS gateway)/404/500.
	for _, code := range []int32{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError} {
		ariStatus.Store(code)
		got, _, err := testClient.FetchRenewalInfo(context.Background(), dir, "abc.def")
		if err != nil || got != nil {
			t.Fatalf("ARI HTTP %d must be non-fatal best-effort: got=%+v err=%v", code, got, err)
		}
	}

	// 4. ComputeARICertID check (including serial with high bit set -> leading 0x00 in DER).
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial := new(big.Int).SetBytes([]byte{0x80, 0x01, 0x02, 0x03}) // high bit set -> DER has leading 0x00
	aki := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	tmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: "ari.example.com"},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(24 * time.Hour),
		AuthorityKeyId: aki,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	ariID, err := ComputeARICertID(certDER)
	if err != nil {
		t.Fatalf("ComputeARICertID: %v", err)
	}
	wantID := base64.RawURLEncoding.EncodeToString(aki) + "." + base64.RawURLEncoding.EncodeToString([]byte{0x00, 0x80, 0x01, 0x02, 0x03})
	if ariID != wantID {
		t.Fatalf("ComputeARICertID = %q, want %q", ariID, wantID)
	}
}

func TestDNSChallengeRecordComputations(t *testing.T) {
	// 1. dns-01
	fqdn, val := ComputeDNS01Record("*.Example.COM.", "tok123", "thumb456")
	if fqdn != "_acme-challenge.example.com." {
		t.Fatalf("dns-01 fqdn = %q", fqdn)
	}
	if val == "" {
		t.Fatal("dns-01 value empty")
	}

	// 2. dns-account-01 (_<hash>._acme-challenge.<domain>.)
	acctURL := "https://dv.acme-v02.api.pki.goog/account/12345"
	accFQDN, accVal := ComputeDNSAccount01Record("*.example.com", "tok123", "thumb456", acctURL)
	if accVal != val {
		t.Fatalf("dns-account-01 value mismatch")
	}
	if !strings.HasPrefix(accFQDN, "_") || !strings.HasSuffix(accFQDN, "._acme-challenge.example.com.") {
		t.Fatalf("unexpected dns-account-01 fqdn: %q", accFQDN)
	}
	label := strings.TrimPrefix(strings.Split(accFQDN, ".")[0], "_")
	if len(label) != 16 {
		t.Fatalf("dns-account-01 hash label length = %d, want 16 (%q)", len(label), label)
	}
	if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(label)); err != nil {
		t.Fatalf("dns-account-01 label not valid base32: %v", err)
	}

	// 3. dns-persist-01
	pFQDN, pVal := ComputeDNSPersist01Record("example.com", "pki.goog.", acctURL, false)
	if pFQDN != "_validation-persist.example.com." || pVal != "pki.goog; accounturi="+acctURL {
		t.Fatalf("dns-persist-01 = (%q, %q)", pFQDN, pVal)
	}
	_, pWildVal := ComputeDNSPersist01Record("*.example.com", "pki.goog", acctURL, true)
	if pWildVal != "pki.goog; accounturi="+acctURL+"; policy=wildcard" {
		t.Fatalf("dns-persist-01 wildcard = %q", pWildVal)
	}
}

func TestZoneACMEClientEdgeCasesRedirectsNonceFallbackAndReasons(t *testing.T) {
	// 1. ParseRevocationReason all reasons + invalid.
	reasons := map[string]int{
		"":                     0,
		"unspecified":          0,
		"keyCompromise":        1,
		"affiliationChanged":   3,
		"superseded":           4,
		"cessationOfOperation": 5,
	}
	for raw, wantCode := range reasons {
		_, code, err := ParseRevocationReason(raw)
		if err != nil || code != wantCode {
			t.Fatalf("ParseRevocationReason(%q) = (%d, %v), want %d", raw, code, err, wantCode)
		}
	}
	if _, _, err := ParseRevocationReason("bogusReason"); err == nil {
		t.Fatal("expected error for unsupported revocation reason")
	}

	// 2. DeferredRetryError & ACMEProblemError formatting/matching.
	defErr := &DeferredRetryError{RetryAfter: 45 * time.Second, Reason: "order poll"}
	if !errors.Is(defErr, ErrACMEDeferredRetry) || !strings.Contains(defErr.Error(), "order poll") {
		t.Fatalf("unexpected DeferredRetryError: %v", defErr)
	}
	if d, ok := ExtractRetryAfter(defErr); !ok || d != 45*time.Second {
		t.Fatalf("ExtractRetryAfter(defErr) = (%s, %v)", d, ok)
	}
	defErrNoReason := &DeferredRetryError{RetryAfter: 20 * time.Second}
	if !strings.Contains(defErrNoReason.Error(), "20s") {
		t.Fatalf("unexpected DeferredRetryError without reason: %v", defErrNoReason)
	}

	prob := &ACMEProblemError{
		Type:   "urn:ietf:params:acme:error:malformed",
		Status: 400,
		Detail: "bad order",
		Subproblems: []ACMESubproblem{
			{Type: "urn:ietf:params:acme:error:rejectedIdentifier", Detail: "invalid domain"},
			{Type: "urn:ietf:params:acme:error:caa"},
		},
	}
	if !strings.Contains(prob.Error(), "invalid domain") || !strings.Contains(prob.Error(), "caa") {
		t.Fatalf("ACMEProblemError.Error missing subproblems: %v", prob.Error())
	}
	rawOnlyProb := &ACMEProblemError{Status: 429, RawBody: "plain-text-limit"}
	if !strings.Contains(rawOnlyProb.Error(), "plain-text-limit") || !errors.Is(rawOnlyProb, ErrACMERateLimited) {
		t.Fatalf("raw-only 429 problem failed: %v", rawOnlyProb)
	}
	reuseProb := &ACMEProblemError{Status: 400, Detail: "The public key has already been used"}
	if !errors.Is(reuseProb, ErrACMEKeyReuseRejected) {
		t.Fatal("expected ErrACMEKeyReuseRejected match on detail")
	}

	// 3. Invalid client configs (non-https, missing/invalid ca_bundle_file).
	if _, err := NewZoneACMEClient(ZoneACMEClientConfig{DirectoryURL: "http://insecure.example/dir"}); err == nil {
		t.Fatal("expected error for http:// directory")
	}
	if _, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL: "https://acme.example/dir",
		CABundleFile: filepath.Join(t.TempDir(), "missing.pem"),
	}); err == nil {
		t.Fatal("expected error for missing ca_bundle_file")
	}
	badBundle := filepath.Join(t.TempDir(), "empty.pem")
	_ = os.WriteFile(badBundle, []byte("not a cert"), 0o600)
	if _, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL: "https://acme.example/dir",
		CABundleFile: badBundle,
	}); err == nil {
		t.Fatal("expected error for invalid ca_bundle_file")
	}

	// 4. HEAD 405 -> GET fallback for FetchNonce + redirect origin check + account-key RevokeCert success.
	var headCalls, getCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/new-nonce":
			if r.Method == http.MethodHead {
				headCalls.Add(1)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			getCalls.Add(1)
			w.Header().Set("Replay-Nonce", "get-nonce-ok")
			w.WriteHeader(http.StatusOK)
		case "/redirect-cross":
			http.Redirect(w, r, "https://other-host.invalid/target", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL: srv.URL + "/directory",
		HTTPClient:   srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if client.DirectoryURL() != srv.URL+"/directory" {
		t.Fatalf("DirectoryURL = %q", client.DirectoryURL())
	}
	nonce, err := client.FetchNonce(context.Background(), srv.URL+"/new-nonce")
	if err != nil || nonce != "get-nonce-ok" || headCalls.Load() != 1 || getCalls.Load() != 1 {
		t.Fatalf("FetchNonce 405->GET fallback failed: nonce=%q err=%v head=%d get=%d", nonce, err, headCalls.Load(), getCalls.Load())
	}

	// Verify checkSameOriginRedirect and checkARIRedirect reject cross-origin / private targets.
	reqBad, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://evil.example/x", nil)
	if err := client.checkSameOriginRedirect(reqBad, nil); err == nil {
		t.Fatal("checkSameOriginRedirect must reject cross-origin redirect")
	}
	reqPriv, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://127.0.0.1/ari", nil)
	if err := client.checkARIRedirect(reqPriv, nil); err == nil {
		t.Fatal("checkARIRedirect must reject loopback target in production mode")
	}
	reqLocalhost, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://localhost/ari", nil)
	if err := client.checkARIRedirect(reqLocalhost, nil); err == nil {
		t.Fatal("checkARIRedirect must reject localhost in production mode")
	}

	// Verify RevokeCert fails cleanly when directory omits revokeCert.
	if err := client.RevokeCert(context.Background(), ACMEDirectory{}, nil, "", []byte{1}, nil, RevocationUnspecified); err == nil {
		t.Fatal("expected error when directory has no revokeCert URL")
	}
}

func TestZoneACMEClientTask163ReviewFixes(t *testing.T) {
	ctx := context.Background()

	// 1. [M5] Expanded disallowed ARI address ranges (CGNAT, RFC 6890, benchmarking, reserved, IPv6 discard/doc).
	disallowed := []string{
		"100.64.0.1", "100.127.255.254",
		"192.0.0.1",
		"198.18.0.1", "198.19.255.254",
		"240.0.0.1",
		"100::1",
		"2001:db8::1",
		"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1",
	}
	for _, s := range disallowed {
		addr := netip.MustParseAddr(s)
		if !isDisallowedARIAddr(addr) {
			t.Errorf("isDisallowedARIAddr(%s) = false, want true", s)
		}
	}
	if isDisallowedARIAddr(netip.MustParseAddr("93.184.216.34")) {
		t.Error("public IPv4 93.184.216.34 should be allowed")
	}
	if isDisallowedARIAddr(netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")) {
		t.Error("public IPv6 should be allowed")
	}

	// 2. [M5] buildHTTPClient chains checkARIRedirect BEFORE custom CheckRedirect AND wraps
	// anti-SSRF DialContext even when base.Transport already has DialContext (e.g. http.DefaultTransport).
	var customRedirectCalled atomic.Bool
	defaultTr, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatal("expected http.DefaultTransport to be *http.Transport")
	}
	baseClient := &http.Client{
		Transport: defaultTr.Clone(),
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			customRedirectCalled.Store(true)
			return nil
		},
	}
	cStrict, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL: "https://acme.example/directory",
		HTTPClient:   baseClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqCGNAT, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://100.64.1.1/ari", nil)
	if err := cStrict.ariHTTPClient.CheckRedirect(reqCGNAT, nil); err == nil {
		t.Fatal("ariHTTPClient.CheckRedirect must block CGNAT redirect even with custom CheckRedirect")
	}
	if customRedirectCalled.Load() {
		t.Fatal("checkARIRedirect must run BEFORE custom CheckRedirect")
	}
	tr, ok := cStrict.ariHTTPClient.Transport.(*http.Transport)
	if !ok || tr.DialContext == nil {
		t.Fatal("expected wrapped *http.Transport with DialContext")
	}
	if _, err := tr.DialContext(ctx, "tcp", "127.0.0.1:443"); err == nil || !strings.Contains(err.Error(), "disallowed") {
		t.Fatalf("expected anti-SSRF DialContext block for 127.0.0.1 with http.DefaultTransport, got %v", err)
	}
	if _, err := tr.DialContext(ctx, "tcp", "100.64.0.1:443"); err == nil || !strings.Contains(err.Error(), "disallowed") {
		t.Fatalf("expected anti-SSRF DialContext block for 100.64.0.1, got %v", err)
	}

	// 3. [Low #1] RawBody preserved in ACMEProblemError.Error() on HTTP 429 when extra JSON fields exist.
	prob429 := &ACMEProblemError{
		Type:    acmeErrorRateLimited,
		Status:  http.StatusTooManyRequests,
		Detail:  "too many failed authorizations",
		RawBody: `{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many failed authorizations","unpause":"https://le.test/unpause?jwt=secret-token"}`,
	}
	if !strings.Contains(prob429.Error(), "too many failed authorizations") || !strings.Contains(prob429.Error(), "https://le.test/unpause?jwt=secret-token") {
		t.Fatalf("429 Error() lost RawBody extra fields: %s", prob429.Error())
	}

	// 4. [Low #3] chainMatchesPreferred skips leaf Subject (certs[0]) and parseAlternateLinkURLs handles commas inside <...> and quotes.
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Real Issuer CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "ISRG Root X2 Spoofed Leaf"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	leafOnlyPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	fullChainPEM := append(bytes.Clone(leafOnlyPEM), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)

	if chainMatchesPreferred(fullChainPEM, "ISRG Root X2") {
		t.Fatal("chainMatchesPreferred must ignore leaf certs[0] Subject")
	}
	if !chainMatchesPreferred(fullChainPEM, "Real Issuer CA") {
		t.Fatal("chainMatchesPreferred should match intermediate certs[1]")
	}
	if chainMatchesPreferred(leafOnlyPEM, "ISRG Root X2") {
		t.Fatal("leaf-only chainMatchesPreferred must not match leaf Subject")
	}
	if !chainMatchesPreferred(leafOnlyPEM, "Real Issuer CA") {
		t.Fatal("leaf-only chainMatchesPreferred should match leaf Issuer")
	}

	links := parseAlternateLinkURLs([]string{
		`<https://ca.test/cert/1,2>; rel="alternate"; title="Chain A, B; C", <https://ca.test/cert/3>; rel="up", <https://ca.test/cert/4>; rel="next alternate"`,
	})
	if len(links) != 2 || links[0] != "https://ca.test/cert/1,2" || links[1] != "https://ca.test/cert/4" {
		t.Fatalf("parseAlternateLinkURLs = %v, want [https://ca.test/cert/1,2 https://ca.test/cert/4]", links)
	}

	// 5. [Low #4 & #7] FetchRenewalInfo rejects unsafe certIDs without issuing HTTP requests;
	// RevokeCert does NOT fall back to leaf key on 429/500; CreateOrder does NOT retry without replaces on 429.
	var ariHits, revokeCalls, orderCalls atomic.Int32
	var revokeStatus atomic.Int32
	revokeStatus.Store(http.StatusInternalServerError)

	mockSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/directory":
			writeZoneTestJSON(t, w, map[string]any{
				"newNonce":    "https://" + r.Host + "/new-nonce",
				"newAccount":  "https://" + r.Host + "/new-account",
				"newOrder":    "https://" + r.Host + "/new-order",
				"revokeCert":  "https://" + r.Host + "/revoke-cert",
				"renewalInfo": "https://" + r.Host + "/renewalInfo",
			})
		case r.URL.Path == "/new-nonce":
			w.Header().Set("Replay-Nonce", "n-163")
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(r.URL.Path, "/renewalInfo/"):
			ariHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"suggestedWindow":{"start":"2026-12-31T00:00:00Z","end":"2026-12-31T06:00:00Z"}}`))
		case r.URL.Path == "/revoke-cert":
			revokeCalls.Add(1)
			w.Header().Set("Replay-Nonce", "n-rev")
			st := int(revokeStatus.Load())
			w.WriteHeader(st)
			if st == http.StatusTooManyRequests {
				_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:rateLimited","detail":"slow down","status":429}`))
			} else {
				_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:serverInternal","detail":"boom","status":500}`))
			}
		case r.URL.Path == "/new-order":
			orderCalls.Add(1)
			w.Header().Set("Replay-Nonce", "n-ord")
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:rateLimited","detail":"rate limited; try ARI replaces later","status":429}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSrv.Close()

	cl, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL:         mockSrv.URL + "/directory",
		HTTPClient:           mockSrv.Client(),
		AllowPrivateARIHosts: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := cl.FetchDirectory(ctx)
	if err != nil {
		t.Fatal(err)
	}

	for _, badID := range []string{"", "../admin", "a/b", "a?x=1", "a#frag", "a..b", ".leading", "trailing."} {
		if info, _, _ := cl.FetchRenewalInfo(ctx, dir, badID); info != nil {
			t.Fatalf("FetchRenewalInfo(%q) should return nil", badID)
		}
	}
	if ariHits.Load() != 0 {
		t.Fatalf("unsafe certIDs must not trigger HTTP requests, got %d hits", ariHits.Load())
	}

	accKey, _ := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	defer accKey.Clear()
	leafAsym, _ := GenerateAsymmetricKey(AlgECDSAP256, GenerateKeyOptions{})
	defer leafAsym.Clear()

	// RevokeCert on 500 must NOT fall back to leaf key (exactly 1 call).
	revokeCalls.Store(0)
	revokeStatus.Store(http.StatusInternalServerError)
	if err := cl.RevokeCert(ctx, dir, accKey, mockSrv.URL+"/acct/1", leafDER, leafAsym, RevocationUnspecified); err == nil {
		t.Fatal("expected error on HTTP 500 revokeCert")
	}
	if revokeCalls.Load() != 1 {
		t.Fatalf("RevokeCert must not fall back to leaf key on 500; got %d calls", revokeCalls.Load())
	}

	// RevokeCert on 429 must NOT fall back to leaf key (exactly 1 call).
	revokeCalls.Store(0)
	revokeStatus.Store(http.StatusTooManyRequests)
	if err := cl.RevokeCert(ctx, dir, accKey, mockSrv.URL+"/acct/1", leafDER, leafAsym, RevocationUnspecified); err == nil {
		t.Fatal("expected error on HTTP 429 revokeCert")
	}
	if revokeCalls.Load() != 1 {
		t.Fatalf("RevokeCert must not fall back to leaf key on 429; got %d calls", revokeCalls.Load())
	}

	// CreateOrder with Replaces on HTTP 429 mentioning "replaces" must NOT retry without replaces.
	orderCalls.Store(0)
	_, _, _, err = cl.CreateOrder(ctx, dir, accKey, mockSrv.URL+"/acct/1", NewOrderRequest{
		Identifiers: []string{"example.com"},
		Replaces:    "abc.def",
	})
	if !errors.Is(err, ErrACMERateLimited) {
		t.Fatalf("expected ErrACMERateLimited, got %v", err)
	}
	if orderCalls.Load() != 1 {
		t.Fatalf("CreateOrder must not fall back without replaces on HTTP 429; got %d calls", orderCalls.Load())
	}
}

func TestTask174ARICrossOriginVsSameOriginAntiSSRF(t *testing.T) {
	ctx := context.Background()

	// 1. [MÉDIO-6] Verify newly added disallowedARIPrefixes are rejected by isDisallowedARIAddr.
	newlyBlocked := []string{
		"0.0.0.0", "0.1.2.3",
		"192.0.2.10",
		"198.51.100.10",
		"203.0.113.10",
		"64:ff9b::192.0.2.1",
		"64:ff9b:1::1",
	}
	for _, ipStr := range newlyBlocked {
		if !isDisallowedARIAddr(netip.MustParseAddr(ipStr)) {
			t.Errorf("isDisallowedARIAddr(%s) = false, want true", ipStr)
		}
	}

	// 2. Cross-origin ARI URLs and redirects to 0.0.0.0/8, 64:ff9b::/96, 64:ff9b:1::/48,
	// and RFC 5737 TEST-NETs MUST be blocked when AllowPrivateARIHosts is false.
	clPub, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL:         "https://acme.example.com/directory",
		AllowPrivateARIHosts: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, rawURL := range []string{
		"https://0.0.0.1/ari",
		"https://192.0.2.10/ari",
		"https://198.51.100.10/ari",
		"https://203.0.113.10/ari",
		"https://[64:ff9b::192.0.2.1]/ari",
		"https://[64:ff9b:1::1]/ari",
	} {
		if err := clPub.validateARIURL(rawURL); err == nil {
			t.Errorf("cross-origin validateARIURL(%s) = nil, want error", rawURL)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err := clPub.checkARIRedirect(req, nil); err == nil {
			t.Errorf("cross-origin checkARIRedirect(%s) = nil, want error", rawURL)
		}
	}

	// 3. Same-origin ARI on the operator-configured directory origin MUST be allowed even when
	// the configured directory lives on an RFC 5737 TEST-NET (e.g. 198.51.100.10 in make zone-certs)
	// or private corporate CA, while any redirect to a distinct origin is still blocked!
	clTestNet, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL:         "https://198.51.100.10/directory",
		AllowPrivateARIHosts: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := clTestNet.validateARIURL("https://198.51.100.10/renewalInfo/abc.def"); err != nil {
		t.Fatalf("same-origin ARI on configured TEST-NET directory should be allowed, got: %v", err)
	}
	if err := clTestNet.validateARIURL("https://198.51.100.20/renewalInfo/abc.def"); err == nil {
		t.Fatal("cross-origin ARI to different TEST-NET host must be blocked")
	}

	// End-to-end TLS test: same-origin ARI on loopback httptest.Server succeeds with AllowPrivateARIHosts=false,
	// whereas a redirect from that same-origin ARI endpoint to a cross-origin private/TEST-NET URL is blocked!
	var redirectToCross atomic.Bool
	sameOriginSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/directory":
			w.Header().Set("Content-Type", "application/json")
			writeZoneTestJSON(t, w, map[string]any{
				"newNonce":    "https://" + r.Host + "/new-nonce",
				"newAccount":  "https://" + r.Host + "/new-account",
				"newOrder":    "https://" + r.Host + "/new-order",
				"renewalInfo": "https://" + r.Host + "/renewal-info",
			})
		case strings.HasPrefix(r.URL.Path, "/renewal-info/"):
			if redirectToCross.Load() {
				http.Redirect(w, r, "https://198.51.100.99/evil-ari", http.StatusFound)
				return
			}
			w.Header().Set("Retry-After", "600")
			w.Header().Set("Content-Type", "application/json")
			writeZoneTestJSON(t, w, map[string]any{
				"suggestedWindow": map[string]string{
					"start": "2027-01-10T00:00:00Z",
					"end":   "2027-01-12T00:00:00Z",
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer sameOriginSrv.Close()

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sameOriginSrv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	sameClient, err := NewZoneACMEClient(ZoneACMEClientConfig{
		DirectoryURL:         sameOriginSrv.URL + "/directory",
		CABundleFile:         caFile,
		AllowPrivateARIHosts: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := sameClient.FetchDirectory(ctx)
	if err != nil {
		t.Fatalf("FetchDirectory: %v", err)
	}
	info, _, err := sameClient.FetchRenewalInfo(ctx, dir, "abc.def")
	if err != nil || info == nil {
		t.Fatalf("same-origin FetchRenewalInfo with AllowPrivateARIHosts=false should succeed, got info=%+v err=%v", info, err)
	}

	// Same-origin ARI redirecting to cross-origin TEST-NET MUST be refused silently (best-effort nil).
	redirectToCross.Store(true)
	infoRedir, _, err := sameClient.FetchRenewalInfo(ctx, dir, "abc.def")
	if err != nil || infoRedir != nil {
		t.Fatalf("cross-origin redirect from same-origin ARI must be blocked, got info=%+v err=%v", infoRedir, err)
	}
}
