package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// fakeACMEServer is a full RFC 8555 ACME CA in-process for testing HTTP-01,
// TLS-ALPN-01 (RFC 8737), ES256 JWS verification, badNonce retries, renewals and failures.
type fakeACMEServer struct {
	t      *testing.T
	srv    *httptest.Server
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate
	caPEM  []byte

	mu                  sync.Mutex
	nowFn               func() time.Time
	nonces              map[string]bool
	accounts            map[string]*ecdsa.PublicKey
	orders              map[string]*fakeOrder
	authzs              map[string]*fakeAuthz
	certs               map[string][]byte
	nextID              int
	offeredChallenges   []string
	forceBadNonceCount  int
	failOrders          bool
	failHTTP01          bool
	issueWrongDomain    string
	issueExpired        bool
	issueCorruptPEM     bool
	http01Target        string // base URL of client's HTTP-01 server (e.g. http://127.0.0.1:xxxx)
	alpnTargetAddr      string // host:port of client's HTTPS/TLS-ALPN-01 listener
	ordersCreated       int
	badNonceReturned    int
	accountsRegistered  int
	omitKeyChange       bool
	failKeyChange       bool
	keyChangesCompleted int
}

type fakeOrder struct {
	id         string
	domain     string
	status     string
	authzID    string
	certID     string
	certPEM    []byte
	errProblem *acmeProblem
}

type fakeAuthz struct {
	id         string
	orderID    string
	domain     string
	status     string
	token      string
	challenges []acmeChallenge
}

func newFakeACMEServer(t *testing.T, nowFn func() time.Time) *fakeACMEServer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Test ACME Root CA", Organization: []string{"uDNS Test CA"}},
		NotBefore:             nowFn().Add(-24 * time.Hour),
		NotAfter:              nowFn().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	s := &fakeACMEServer{
		t:                 t,
		caKey:             caKey,
		caCert:            caCert,
		caPEM:             caPEM,
		nowFn:             nowFn,
		nonces:            make(map[string]bool),
		accounts:          make(map[string]*ecdsa.PublicKey),
		orders:            make(map[string]*fakeOrder),
		authzs:            make(map[string]*fakeAuthz),
		certs:             make(map[string][]byte),
		offeredChallenges: []string{"http-01", "tls-alpn-01"},
	}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *fakeACMEServer) directoryURL() string { return s.srv.URL + "/directory" }
func (s *fakeACMEServer) httpClient() *http.Client {
	return s.srv.Client()
}

func (s *fakeACMEServer) issueNonceLocked() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	n := base64.RawURLEncoding.EncodeToString(b[:])
	s.nonces[n] = true
	return n
}

func writeTestJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Errorf("marshal test JSON: %v", err)
		return
	}
	_, _ = w.Write(b)
}

func (s *fakeACMEServer) writeProblem(w http.ResponseWriter, status int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	writeTestJSON(s.t, w, acmeProblem{Type: typ, Detail: detail, Status: status})
}

func (s *fakeACMEServer) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/directory":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		s.mu.Lock()
		omitKC := s.omitKeyChange
		s.mu.Unlock()
		dir := acmeDirectory{
			NewNonce:   s.srv.URL + "/new-nonce",
			NewAccount: s.srv.URL + "/new-account",
			NewOrder:   s.srv.URL + "/new-order",
		}
		if !omitKC {
			dir.KeyChange = s.srv.URL + "/key-change"
		}
		writeTestJSON(s.t, w, dir)
		return

	case "/new-nonce":
		s.mu.Lock()
		nonce := s.issueNonceLocked()
		s.mu.Unlock()
		w.Header().Set("Replay-Nonce", nonce)
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	nextNonce := s.issueNonceLocked()
	s.mu.Unlock()
	w.Header().Set("Replay-Nonce", nextNonce)

	var jws jwsBody
	if err := json.Unmarshal(body, &jws); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid JWS JSON")
		return
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(jws.Protected)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid protected header")
		return
	}
	var hdr jwsProtectedHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid protected JSON")
		return
	}
	if hdr.Alg != "ES256" {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badSignatureAlgorithm", "only ES256 allowed")
		return
	}
	wantURL := s.srv.URL + r.URL.RequestURI()
	if hdr.URL != wantURL {
		s.writeProblem(w, http.StatusUnauthorized, "urn:ietf:params:acme:error:unauthorized", fmt.Sprintf("url mismatch: got %q want %q", hdr.URL, wantURL))
		return
	}

	s.mu.Lock()
	if s.forceBadNonceCount > 0 {
		s.forceBadNonceCount--
		s.badNonceReturned++
		s.mu.Unlock()
		s.writeProblem(w, http.StatusBadRequest, acmeErrorBadNonce, "forced bad nonce")
		return
	}
	if !s.nonces[hdr.Nonce] {
		s.badNonceReturned++
		s.mu.Unlock()
		s.writeProblem(w, http.StatusBadRequest, acmeErrorBadNonce, "unknown or reused nonce")
		return
	}
	delete(s.nonces, hdr.Nonce)
	s.mu.Unlock()

	var pub *ecdsa.PublicKey
	if r.URL.Path == "/new-account" {
		if hdr.JWK == nil || hdr.KID != "" {
			s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "newAccount requires jwk without kid")
			return
		}
		pub, err = parseECJWK(hdr.JWK)
		if err != nil {
			s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
			return
		}
	} else {
		if hdr.KID == "" || hdr.JWK != nil {
			s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "request requires kid without jwk")
			return
		}
		s.mu.Lock()
		pub = s.accounts[hdr.KID]
		s.mu.Unlock()
		if pub == nil {
			s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:accountDoesNotExist", "unknown account")
			return
		}
	}

	if !verifyJWSES256(pub, jws.Protected, jws.Payload, jws.Signature) {
		s.writeProblem(w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", "invalid JWS signature")
		return
	}

	var payload []byte
	if jws.Payload != "" {
		payload, err = base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil {
			s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid payload base64")
			return
		}
	}

	switch {
	case r.URL.Path == "/new-account":
		s.handleNewAccount(w, pub, payload)
	case r.URL.Path == "/key-change":
		s.handleKeyChange(w, hdr.KID, pub, payload)
	case r.URL.Path == "/new-order":
		s.handleNewOrder(w, payload)
	case strings.HasPrefix(r.URL.Path, "/authz/"):
		if jws.Payload != "" {
			s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "authz requires POST-as-GET")
			return
		}
		s.handleGetAuthz(w, strings.TrimPrefix(r.URL.Path, "/authz/"))
	case strings.HasPrefix(r.URL.Path, "/challenge/"):
		s.handleRespondChallenge(r.Context(), w, pub, strings.TrimPrefix(r.URL.Path, "/challenge/"), payload)
	case strings.HasPrefix(r.URL.Path, "/finalize/"):
		s.handleFinalize(w, strings.TrimPrefix(r.URL.Path, "/finalize/"), payload)
	case strings.HasPrefix(r.URL.Path, "/order/"):
		if jws.Payload != "" {
			s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "order poll requires POST-as-GET")
			return
		}
		s.handleGetOrder(w, strings.TrimPrefix(r.URL.Path, "/order/"))
	case strings.HasPrefix(r.URL.Path, "/cert/"):
		if jws.Payload != "" {
			s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "certificate download requires POST-as-GET")
			return
		}
		s.handleGetCert(w, strings.TrimPrefix(r.URL.Path, "/cert/"))
	default:
		http.NotFound(w, r)
	}
}

func (s *fakeACMEServer) handleNewAccount(w http.ResponseWriter, pub *ecdsa.PublicKey, payload []byte) {
	var req struct {
		TermsOfServiceAgreed bool     `json:"termsOfServiceAgreed"`
		Contact              []string `json:"contact"`
	}
	if err := json.Unmarshal(payload, &req); err != nil || !req.TermsOfServiceAgreed {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "termsOfServiceAgreed must be true")
		return
	}
	s.mu.Lock()
	s.nextID++
	s.accountsRegistered++
	accURL := fmt.Sprintf("%s/acct/%d", s.srv.URL, s.nextID)
	s.accounts[accURL] = pub
	s.mu.Unlock()

	w.Header().Set("Location", accURL)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	writeTestJSON(s.t, w, struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact,omitempty"`
	}{Status: "valid", Contact: req.Contact})
}

func (s *fakeACMEServer) handleKeyChange(w http.ResponseWriter, accountURL string, oldPub *ecdsa.PublicKey, payload []byte) {
	// Parse inner flattened JWS (RFC 8555 §7.3.5).
	var inner jwsBody
	if err := json.Unmarshal(payload, &inner); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid inner JWS JSON")
		return
	}
	innerHdrBytes, err := base64.RawURLEncoding.DecodeString(inner.Protected)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid inner protected header")
		return
	}
	// RFC 8555 §7.3.5: inner JWS MUST NOT contain a "nonce" header parameter.
	var rawHdr map[string]json.RawMessage
	if err := json.Unmarshal(innerHdrBytes, &rawHdr); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid inner protected JSON")
		return
	}
	if _, hasNonce := rawHdr["nonce"]; hasNonce {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "inner JWS MUST NOT contain nonce")
		return
	}
	var innerHdr jwsProtectedHeader
	if err := json.Unmarshal(innerHdrBytes, &innerHdr); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid inner protected fields")
		return
	}
	if innerHdr.Alg != "ES256" || innerHdr.JWK == nil || innerHdr.KID != "" {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "inner JWS requires ES256 and jwk without kid")
		return
	}
	wantURL := s.srv.URL + "/key-change"
	if innerHdr.URL != wantURL {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "inner JWS url mismatch")
		return
	}
	newPub, err := parseECJWK(innerHdr.JWK)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	if !verifyJWSES256(newPub, inner.Protected, inner.Payload, inner.Signature) {
		s.writeProblem(w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", "invalid inner JWS signature")
		return
	}
	innerPayloadBytes, err := base64.RawURLEncoding.DecodeString(inner.Payload)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid inner payload base64")
		return
	}
	var innerReq struct {
		Account string `json:"account"`
		OldKey  ecJWK  `json:"oldKey"`
	}
	if err := json.Unmarshal(innerPayloadBytes, &innerReq); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid inner payload JSON")
		return
	}
	if innerReq.Account != accountURL {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "inner account URL does not match outer kid")
		return
	}
	oldJWK, err := makeECJWK(oldPub)
	if err != nil || innerReq.OldKey != oldJWK {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "inner oldKey does not match current account key")
		return
	}

	s.mu.Lock()
	if s.failKeyChange {
		s.mu.Unlock()
		s.writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", "simulated CA keyChange failure")
		return
	}
	s.accounts[accountURL] = newPub
	s.keyChangesCompleted++
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	writeTestJSON(s.t, w, struct {
		Status string `json:"status"`
	}{Status: "valid"})
}

func (s *fakeACMEServer) handleNewOrder(w http.ResponseWriter, payload []byte) {
	s.mu.Lock()
	if s.failOrders {
		s.mu.Unlock()
		s.writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", "CA maintenance failure")
		return
	}
	s.mu.Unlock()

	var req struct {
		Identifiers []acmeIdentifier `json:"identifiers"`
	}
	if err := json.Unmarshal(payload, &req); err != nil || len(req.Identifiers) != 1 || req.Identifiers[0].Type != "dns" {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid identifiers")
		return
	}
	domain := req.Identifiers[0].Value

	var tokBytes [24]byte
	_, _ = rand.Read(tokBytes[:])
	token := base64.RawURLEncoding.EncodeToString(tokBytes[:])

	s.mu.Lock()
	s.nextID++
	orderID := fmt.Sprintf("ord-%d", s.nextID)
	authzID := fmt.Sprintf("authz-%d", s.nextID)
	s.ordersCreated++

	challenges := make([]acmeChallenge, 0, len(s.offeredChallenges))
	for _, typ := range s.offeredChallenges {
		challenges = append(challenges, acmeChallenge{
			Type:   typ,
			URL:    fmt.Sprintf("%s/challenge/%s/%s", s.srv.URL, authzID, typ),
			Token:  token,
			Status: "pending",
		})
	}
	s.authzs[authzID] = &fakeAuthz{
		id:         authzID,
		orderID:    orderID,
		domain:     domain,
		status:     "pending",
		token:      token,
		challenges: challenges,
	}
	s.orders[orderID] = &fakeOrder{
		id:      orderID,
		domain:  domain,
		status:  "pending",
		authzID: authzID,
	}
	s.mu.Unlock()

	w.Header().Set("Location", s.srv.URL+"/order/"+orderID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	writeTestJSON(s.t, w, acmeOrder{
		Status:         "pending",
		Identifiers:    req.Identifiers,
		Authorizations: []string{s.srv.URL + "/authz/" + authzID},
		Finalize:       s.srv.URL + "/finalize/" + orderID,
	})
}

func (s *fakeACMEServer) handleGetAuthz(w http.ResponseWriter, authzID string) {
	s.mu.Lock()
	a := s.authzs[authzID]
	if a == nil {
		s.mu.Unlock()
		http.NotFound(w, &http.Request{})
		return
	}
	resp := acmeAuthorization{
		Status:     a.status,
		Identifier: acmeIdentifier{Type: "dns", Value: a.domain},
		Challenges: append([]acmeChallenge(nil), a.challenges...),
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	writeTestJSON(s.t, w, resp)
}

func (s *fakeACMEServer) handleRespondChallenge(ctx context.Context, w http.ResponseWriter, pub *ecdsa.PublicKey, rest string, payload []byte) {
	if string(bytes.TrimSpace(payload)) != "{}" {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "challenge response must be {}")
		return
	}
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 {
		http.NotFound(w, &http.Request{})
		return
	}
	authzID, chalType := parts[0], parts[1]

	s.mu.Lock()
	a := s.authzs[authzID]
	if a == nil {
		s.mu.Unlock()
		http.NotFound(w, &http.Request{})
		return
	}
	domain := a.domain
	token := a.token
	httpTarget := s.http01Target
	alpnAddr := s.alpnTargetAddr
	failHTTP := s.failHTTP01
	s.mu.Unlock()

	thumb, err := jwkThumbprint(pub)
	if err != nil {
		s.writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", err.Error())
		return
	}
	expectedKeyAuth := token + "." + thumb

	var valErr error
	switch chalType {
	case "http-01":
		if failHTTP {
			valErr = errors.New("simulated HTTP-01 failure")
		} else {
			valErr = verifyHTTP01(ctx, httpTarget, token, expectedKeyAuth)
		}
	case "tls-alpn-01":
		valErr = verifyTLSALPN01(ctx, alpnAddr, domain, expectedKeyAuth)
	default:
		valErr = fmt.Errorf("unknown challenge type %q", chalType)
	}

	s.mu.Lock()
	ord := s.orders[a.orderID]
	if valErr != nil {
		a.status = "invalid"
		for i := range a.challenges {
			if a.challenges[i].Type == chalType {
				a.challenges[i].Status = "invalid"
				a.challenges[i].Error = &acmeProblem{
					Type:   "urn:ietf:params:acme:error:unauthorized",
					Detail: valErr.Error(),
					Status: http.StatusForbidden,
				}
			}
		}
		if ord != nil {
			ord.status = "invalid"
		}
	} else {
		a.status = "valid"
		for i := range a.challenges {
			if a.challenges[i].Type == chalType {
				a.challenges[i].Status = "valid"
			}
		}
		if ord != nil {
			ord.status = "ready"
		}
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	writeTestJSON(s.t, w, map[string]string{"status": "processing"})
}

func (s *fakeACMEServer) handleFinalize(w http.ResponseWriter, orderID string, payload []byte) {
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid finalize JSON")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "invalid CSR base64")
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "invalid CSR signature")
		return
	}

	s.mu.Lock()
	ord := s.orders[orderID]
	if ord == nil {
		s.mu.Unlock()
		http.NotFound(w, &http.Request{})
		return
	}
	now := s.nowFn().UTC().Truncate(time.Second)
	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.Add(90 * 24 * time.Hour)
	if s.issueExpired {
		notBefore = now.Add(-48 * time.Hour)
		notAfter = now.Add(-1 * time.Hour)
	}
	dnsName := ord.domain
	if s.issueWrongDomain != "" {
		dnsName = s.issueWrongDomain
	}
	corruptPEM := s.issueCorruptPEM
	s.nextID++
	serial := big.NewInt(int64(1000 + s.nextID))
	certID := fmt.Sprintf("cert-%d", s.nextID)
	s.mu.Unlock()

	var chainPEM []byte
	if corruptPEM {
		chainPEM = []byte("not a valid certificate chain")
	} else {
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: dnsName},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              []string{dnsName},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, s.caCert, csr.PublicKey, s.caKey)
		if err != nil {
			s.writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", err.Error())
			return
		}
		leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		chainPEM = append([]byte(nil), leafPEM...)
		chainPEM = append(chainPEM, s.caPEM...)
	}

	s.mu.Lock()
	ord.status = "valid"
	ord.certID = certID
	ord.certPEM = chainPEM
	s.certs[certID] = chainPEM
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	writeTestJSON(s.t, w, acmeOrder{
		Status:      "valid",
		Finalize:    s.srv.URL + "/finalize/" + orderID,
		Certificate: s.srv.URL + "/cert/" + certID,
	})
}

func (s *fakeACMEServer) handleGetOrder(w http.ResponseWriter, orderID string) {
	s.mu.Lock()
	ord := s.orders[orderID]
	if ord == nil {
		s.mu.Unlock()
		http.NotFound(w, &http.Request{})
		return
	}
	resp := acmeOrder{
		Status:         ord.status,
		Authorizations: []string{s.srv.URL + "/authz/" + ord.authzID},
		Finalize:       s.srv.URL + "/finalize/" + orderID,
		Error:          ord.errProblem,
	}
	if ord.certID != "" {
		resp.Certificate = s.srv.URL + "/cert/" + ord.certID
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	writeTestJSON(s.t, w, resp)
}

func (s *fakeACMEServer) handleGetCert(w http.ResponseWriter, certID string) {
	s.mu.Lock()
	chain := s.certs[certID]
	s.mu.Unlock()
	if len(chain) == 0 {
		http.NotFound(w, &http.Request{})
		return
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(chain)
}

func parseECJWK(jwk *ecJWK) (*ecdsa.PublicKey, error) {
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, errors.New("unsupported JWK key type/curve")
	}
	xb, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(xb) != 32 {
		return nil, errors.New("invalid JWK x")
	}
	yb, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(yb) != 32 {
		return nil, errors.New("invalid JWK y")
	}
	raw := make([]byte, 65)
	raw[0] = 0x04
	copy(raw[1:33], xb)
	copy(raw[33:65], yb)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}

func verifyJWSES256(pub *ecdsa.PublicKey, protectedB64, payloadB64, sigB64 string) bool {
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != 64 {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256([]byte(protectedB64 + "." + payloadB64))
	return ecdsa.Verify(pub, digest[:], r, s)
}

func verifyHTTP01(ctx context.Context, baseURL, token, wantKeyAuth string) error {
	if baseURL == "" {
		return errors.New("HTTP-01 target server not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+acmeChallengePrefix+token, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP-01 returned status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		return fmt.Errorf("HTTP-01 unexpected Content-Type %q", ct)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if string(body) != wantKeyAuth {
		return fmt.Errorf("HTTP-01 body mismatch: got %q want %q", string(body), wantKeyAuth)
	}
	return nil
}

// verifyTLSALPN01 connects over TLS with ALPN "acme-tls/1" and validates the
// RFC 8737 certificate, SAN dNSName, and critical id-pe-acmeIdentifier ASN.1 extension.
func verifyTLSALPN01(ctx context.Context, addr, domain, wantKeyAuth string) error {
	if addr == "" {
		return errors.New("TLS-ALPN-01 target address not configured")
	}
	dialer := &tls.Dialer{
		Config: &tls.Config{
			ServerName:         domain,
			NextProtos:         []string{ALPNProto},
			InsecureSkipVerify: true, //nolint:gosec // G402: RFC 8737 validation inspects self-signed challenge certificate directly
		},
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("TLS-ALPN-01 dial failed: %w", err)
	}
	conn, ok := rawConn.(*tls.Conn)
	if !ok {
		_ = rawConn.Close()
		return errors.New("TLS-ALPN-01 dialer did not return *tls.Conn")
	}
	defer func() { _ = conn.Close() }()

	state := conn.ConnectionState()
	if state.NegotiatedProtocol != ALPNProto {
		return fmt.Errorf("unexpected ALPN protocol %q, want %q", state.NegotiatedProtocol, ALPNProto)
	}
	if len(state.PeerCertificates) != 1 {
		return fmt.Errorf("expected 1 peer certificate, got %d", len(state.PeerCertificates))
	}
	cert := state.PeerCertificates[0]
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != domain {
		return fmt.Errorf("unexpected SAN DNSNames %v, want [%s]", cert.DNSNames, domain)
	}

	var foundExt *pkix.Extension
	for i := range cert.Extensions {
		if cert.Extensions[i].Id.Equal(oidACMEIdentifier) {
			foundExt = &cert.Extensions[i]
			break
		}
	}
	if foundExt == nil {
		return errors.New("missing id-pe-acmeIdentifier extension (1.3.6.1.5.5.7.1.31)")
	}
	if !foundExt.Critical {
		return errors.New("id-pe-acmeIdentifier extension must be marked critical")
	}
	var gotDigest []byte
	rest, err := asn1.Unmarshal(foundExt.Value, &gotDigest)
	if err != nil {
		return fmt.Errorf("invalid ASN.1 OCTET STRING in id-pe-acmeIdentifier: %w", err)
	}
	if len(rest) != 0 {
		return errors.New("trailing bytes in id-pe-acmeIdentifier OCTET STRING")
	}
	wantDigest := sha256.Sum256([]byte(wantKeyAuth))
	if !bytes.Equal(gotDigest, wantDigest[:]) {
		return fmt.Errorf("acmeIdentifier digest mismatch: got %s want %s",
			hex.EncodeToString(gotDigest), hex.EncodeToString(wantDigest[:]))
	}
	return nil
}

func startTLSALPNListener(t *testing.T, m *ACME) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", m.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.HandshakeContext(context.Background())
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestACMEConfigValidation(t *testing.T) {
	dir := t.TempDir()

	// Must refuse without accept_terms.
	if _, err := NewACME(ACMEConfig{
		Domain:      "ns1.example.net",
		DataDir:     dir,
		AcceptTerms: false,
	}); err == nil || !strings.Contains(err.Error(), "accept_terms") {
		t.Errorf("expected accept_terms refusal, got: %v", err)
	}

	// Default directory when empty must be Let's Encrypt v2 production (D-0053).
	m, err := NewACME(ACMEConfig{
		Domain:      "NS1.Example.Net.",
		DataDir:     dir,
		AcceptTerms: true,
	})
	if err != nil {
		t.Fatalf("NewACME with defaults failed: %v", err)
	}
	if m.Directory() != DefaultACMEDirectory {
		t.Errorf("Directory() = %q, want %q", m.Directory(), DefaultACMEDirectory)
	}
	if m.Domain() != "ns1.example.net" {
		t.Errorf("Domain() = %q, want ns1.example.net", m.Domain())
	}

	// Invalid domains must be rejected.
	badDomains := []string{
		"",
		"localhost",
		"127.0.0.1",
		"::1",
		"*.example.net",
		"bad..example.net",
		"-bad.example.net",
		"bad-.example.net",
		"bad host.example.net",
		" leading.example.net",
		"example.123",
		strings.Repeat("a", 64) + ".example.net",
		strings.Repeat("a.", 128) + "net",
	}
	for _, d := range badDomains {
		if _, err := NewACME(ACMEConfig{Domain: d, DataDir: dir, AcceptTerms: true}); err == nil {
			t.Errorf("expected invalid domain %q to be rejected", d)
		}
	}

	// Invalid directories must be rejected.
	badDirs := []string{
		"http://acme.example.net/directory",
		"https://user:pass@acme.example.net/directory",
		"https://acme.example.net/directory?foo=bar",
		"https://acme.example.net/directory?",
		"https://acme.example.net/directory#frag",
		"https://acme.example.net/directory#",
		"https://:443/directory",
		"https://",
	}
	for _, u := range badDirs {
		if _, err := NewACME(ACMEConfig{Domain: "ns1.example.net", Directory: u, DataDir: dir, AcceptTerms: true}); err == nil {
			t.Errorf("expected invalid directory %q to be rejected", u)
		}
	}

	// Empty DataDir and unsupported challenge must be rejected.
	if _, err := NewACME(ACMEConfig{Domain: "ns1.example.net", AcceptTerms: true}); err == nil {
		t.Error("expected empty DataDir to be rejected")
	}
	if _, err := NewACME(ACMEConfig{Domain: "ns1.example.net", DataDir: dir, AcceptTerms: true, Challenge: "dns-01"}); err == nil {
		t.Error("expected unsupported challenge dns-01 to be rejected")
	}
}

func TestACMEHTTP01BadNonceAndPersistence(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ca := newFakeACMEServer(t, func() time.Time { return now })
	ca.forceBadNonceCount = 2 // force two badNonce retries!

	dataDir := t.TempDir()
	m, err := NewACME(ACMEConfig{
		Domain:         "ns1.example.net",
		Email:          "ops@example.net",
		Directory:      ca.directoryURL(),
		AcceptTerms:    true,
		DataDir:        dataDir,
		HTTPPortActive: true,
		HTTPClient:     ca.httpClient(),
		Now:            func() time.Time { return now },
		PollInterval:   5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	var _ Provider = m

	httpSrv := httptest.NewServer(m.WrapHTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})))
	t.Cleanup(httpSrv.Close)
	ca.http01Target = httpSrv.URL

	if err := m.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure (HTTP-01) failed: %v", err)
	}
	if ca.badNonceReturned < 2 {
		t.Errorf("expected at least 2 badNonce retries, got %d", ca.badNonceReturned)
	}

	// Verify active certificate and status.
	certObj, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "ns1.example.net"})
	if err != nil || certObj == nil || certObj.Leaf == nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}
	if err := certObj.Leaf.VerifyHostname("ns1.example.net"); err != nil {
		t.Fatalf("VerifyHostname failed: %v", err)
	}
	if len(certObj.Certificate) != 2 {
		t.Errorf("expected 2-cert chain (leaf + CA), got %d", len(certObj.Certificate))
	}
	st := m.Status()
	if st.Source != SourceACME || st.RenewalFailing || st.LastError != "" || !st.NotAfter.Equal(m.Expires()) {
		t.Errorf("unexpected status after issuance: %+v", st)
	}
	if !strings.Contains(st.Issuer, "Test ACME Root CA") {
		t.Errorf("unexpected issuer: %q", st.Issuer)
	}

	// Verify permissions: 0700 directory, 0600 files.
	acmeDir := filepath.Join(dataDir, "acme")
	dinfo, err := os.Stat(acmeDir)
	if err != nil {
		t.Fatal(err)
	}
	if dinfo.Mode().Perm() != 0o700 {
		t.Errorf("acme dir perm = %o, want 0700", dinfo.Mode().Perm())
	}
	for _, name := range []string{accountKeyFile, accountMetaFile, certKeyFile, certChainFile} {
		fi, err := os.Stat(filepath.Join(acmeDir, name))
		if err != nil {
			t.Fatalf("missing persisted file %s: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s perm = %o, want 0600", name, fi.Mode().Perm())
		}
	}

	// Verify non-challenge path still routes to wrapped handler, and invalid challenge requests get 404/405.
	resp, err := http.Get(httpSrv.URL + "/api/other") //nolint:noctx // test against local httptest server
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot {
		t.Errorf("wrapped handler status = %d, want 418", resp.StatusCode)
	}
	resp, err = http.Post(httpSrv.URL+acmeChallengePrefix+"abc", "text/plain", nil) //nolint:noctx // test against local httptest server
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST to challenge status = %d, want 405", resp.StatusCode)
	}
	resp, err = http.Get(httpSrv.URL + acmeChallengePrefix + "../secret") //nolint:noctx // test against local httptest server
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("traversal token status = %d, want 404", resp.StatusCode)
	}

	// Simulate restart: new ACME instance must load persisted cert & account without contacting CA.
	ordersBefore := ca.ordersCreated
	accountsBefore := ca.accountsRegistered
	m2, err := NewACME(ACMEConfig{
		Domain:         "ns1.example.net",
		Email:          "ops@example.net",
		Directory:      ca.directoryURL(),
		AcceptTerms:    true,
		DataDir:        dataDir,
		HTTPPortActive: true,
		HTTPClient:     ca.httpClient(),
		Now:            func() time.Time { return now },
		PollInterval:   5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewACME after restart failed: %v", err)
	}
	if m2.NeedsRenewal() {
		t.Fatal("restarted instance should not need renewal for fresh 90d cert")
	}
	if !m2.Expires().Equal(m.Expires()) {
		t.Errorf("restarted Expires = %v, want %v", m2.Expires(), m.Expires())
	}
	if err := m2.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure after restart failed: %v", err)
	}
	if ca.ordersCreated != ordersBefore || ca.accountsRegistered != accountsBefore {
		t.Errorf("restart triggered unexpected CA traffic: orders %d->%d, accounts %d->%d",
			ordersBefore, ca.ordersCreated, accountsBefore, ca.accountsRegistered)
	}
}

func TestACMETLSALPN01AndFallback(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ca := newFakeACMEServer(t, func() time.Time { return now })

	// Case 1: HTTPS active without HTTP -> chooses TLS-ALPN-01 directly.
	dataDir := t.TempDir()
	m, err := NewACME(ACMEConfig{
		Domain:          "ns2.example.net",
		Directory:       ca.directoryURL(),
		AcceptTerms:     true,
		DataDir:         dataDir,
		HTTPPortActive:  false,
		HTTPSPortActive: true,
		HTTPClient:      ca.httpClient(),
		Now:             func() time.Time { return now },
		PollInterval:    5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	alpnAddr := startTLSALPNListener(t, m)
	ca.alpnTargetAddr = alpnAddr

	if err := m.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure (TLS-ALPN-01) failed: %v", err)
	}

	// After issuance, normal HTTPS handshake on the same listener serves the issued cert,
	// while acme-tls/1 ALPN returns an error because the challenge is cleaned up.
	pool := x509.NewCertPool()
	pool.AddCert(ca.caCert)
	dialer := &tls.Dialer{
		Config: &tls.Config{
			ServerName: "ns2.example.net",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
			Time:       func() time.Time { return now },
		},
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", alpnAddr)
	if err != nil {
		t.Fatalf("HTTPS dial after TLS-ALPN-01 issuance failed: %v", err)
	}
	_ = conn.Close()

	if _, err := m.GetCertificate(&tls.ClientHelloInfo{
		ServerName:      "ns2.example.net",
		SupportedProtos: []string{ALPNProto},
	}); err == nil {
		t.Error("expected error for acme-tls/1 after challenge cleanup")
	}

	// Case 2: Both HTTP and HTTPS active, HTTP-01 fails -> falls back to TLS-ALPN-01!
	ca.mu.Lock()
	ca.failHTTP01 = true
	ca.mu.Unlock()

	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns3.example.net",
		Level:   ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()

	m2, err := NewACME(ACMEConfig{
		Domain:          "ns3.example.net",
		Directory:       ca.directoryURL(),
		AcceptTerms:     true,
		DataDir:         t.TempDir(),
		HTTPPortActive:  true,
		HTTPSPortActive: true,
		HTTPClient:      ca.httpClient(),
		Logger:          logger,
		Now:             func() time.Time { return now },
		PollInterval:    5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ca.mu.Lock()
	ca.alpnTargetAddr = startTLSALPNListener(t, m2)
	ca.mu.Unlock()

	if err := m2.Ensure(context.Background()); err != nil {
		t.Fatalf("fallback from HTTP-01 to TLS-ALPN-01 failed: %v", err)
	}
	if m2.Expires().IsZero() {
		t.Fatal("expected valid cert after TLS-ALPN-01 fallback")
	}
}

func TestACMERenewalAtOneThirdAndFailurePreservesCert(t *testing.T) {
	var nowMu sync.Mutex
	curTime := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}
	setNow := func(t time.Time) {
		nowMu.Lock()
		curTime = t
		nowMu.Unlock()
	}

	ca := newFakeACMEServer(t, getNow)
	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.example.net",
		Level:   ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()

	m, err := NewACME(ACMEConfig{
		Domain:          "ns1.example.net",
		Directory:       ca.directoryURL(),
		AcceptTerms:     true,
		DataDir:         t.TempDir(),
		HTTPPortActive:  true,
		HTTPClient:      ca.httpClient(),
		Logger:          logger,
		Now:             getNow,
		CheckInterval:   15 * time.Millisecond,
		MinRetryBackoff: 15 * time.Millisecond,
		MaxRetryBackoff: 50 * time.Millisecond,
		PollInterval:    5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(m.HTTPHandler())
	t.Cleanup(httpSrv.Close)
	ca.http01Target = httpSrv.URL

	// Initial issuance (90-day validity).
	if err := m.Ensure(context.Background()); err != nil {
		t.Fatalf("initial Ensure failed: %v", err)
	}
	firstCert, err := m.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	firstSerial := firstCert.Leaf.SerialNumber
	firstNotAfter := firstCert.Leaf.NotAfter

	// Advance clock to 59 days (31 days remaining > 1/3 of 90d): must NOT renew.
	setNow(curTime.Add(59 * 24 * time.Hour))
	if m.NeedsRenewal() {
		t.Fatal("NeedsRenewal should be false when > 1/3 lifetime remains")
	}
	ordersBefore := ca.ordersCreated
	if err := m.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ca.ordersCreated != ordersBefore {
		t.Fatal("Ensure should not contact CA when > 1/3 lifetime remains")
	}

	// Advance clock to 60 days + 1 minute (<= 1/3 remaining): renewal is due!
	// First make CA fail: existing certificate MUST stay active and RenewalFailing must be true.
	setNow(firstNotAfter.Add(-30*24*time.Hour + time.Minute))
	// Check boundary: lifetime is 90d+5m, 1/3 is 30d+1m40s, so 30d-1m remaining is <= lifetime/3.
	if !m.NeedsRenewal() {
		t.Fatal("NeedsRenewal should be true at <= 1/3 remaining lifetime")
	}

	ca.mu.Lock()
	ca.failOrders = true
	ca.mu.Unlock()

	if err := m.Ensure(context.Background()); err == nil {
		t.Fatal("expected renewal failure when CA returns 500")
	}
	stillActive, err := m.GetCertificate(nil)
	if err != nil || stillActive == nil || stillActive.Leaf.SerialNumber.Cmp(firstSerial) != 0 {
		t.Fatalf("failed renewal must preserve active certificate: got %v, err=%v", stillActive, err)
	}
	st := m.Status()
	if !st.RenewalFailing || st.LastError == "" || !st.NotAfter.Equal(firstNotAfter) {
		t.Fatalf("unexpected status on renewal failure: %+v", st)
	}

	// Start background Run loop, then heal CA: Run must automatically renew and clear RenewalFailing.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(ctx)
	}()

	// Wait briefly while CA is still failing so backoff exercises, then restore CA.
	time.Sleep(35 * time.Millisecond)
	ca.mu.Lock()
	ca.failOrders = false
	ca.mu.Unlock()

	deadline := time.After(3 * time.Second)
	for {
		c, err := m.GetCertificate(nil)
		st = m.Status()
		if err == nil && c != nil && c.Leaf.SerialNumber.Cmp(firstSerial) != 0 && !st.RenewalFailing {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("Run loop did not renew certificate; status=%+v", m.Status())
		case <-time.After(10 * time.Millisecond):
		}
	}

	st = m.Status()
	if st.RenewalFailing || st.LastError != "" || !st.NotAfter.After(firstNotAfter) {
		t.Fatalf("unexpected status after automatic renewal: %+v", st)
	}

	cancel()
	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit on context cancel")
	}

	_ = logger.Shutdown(context.Background())
	if !strings.Contains(logBuf.String(), "ACME certificate renewal failed; keeping current certificate") {
		t.Errorf("expected structured renewal failure log, got:\n%s", logBuf.String())
	}
}

func TestACMESymlinkRejection(t *testing.T) {
	outside := t.TempDir()
	secretTarget := filepath.Join(outside, "target")
	write(t, secretTarget, []byte("outside"))

	// Case 1: <data_dir>/acme itself is a symlink.
	dataDir1 := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dataDir1, "acme")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewACME(ACMEConfig{
		Domain:      "ns1.example.net",
		DataDir:     dataDir1,
		AcceptTerms: true,
	}); err == nil || !errors.Is(err, errSymlink) {
		t.Errorf("expected symlink error for acme dir, got: %v", err)
	}

	// Case 2: each persisted file inside <data_dir>/acme/ as a symlink must be rejected.
	for _, fname := range []string{accountKeyFile, accountMetaFile, certKeyFile, certChainFile} {
		dataDir := t.TempDir()
		acmeDir := filepath.Join(dataDir, "acme")
		if err := os.MkdirAll(acmeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretTarget, filepath.Join(acmeDir, fname)); err != nil {
			t.Fatal(err)
		}
		if _, err := NewACME(ACMEConfig{
			Domain:      "ns1.example.net",
			DataDir:     dataDir,
			AcceptTerms: true,
		}); err == nil || !errors.Is(err, errSymlink) {
			t.Errorf("expected symlink error for %s, got: %v", fname, err)
		}
	}

	// Case 3: writeSecureFile must also refuse to overwrite a symlink created later.
	store, err := newACMEStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretTarget, filepath.Join(store.dir, certChainFile)); err != nil {
		t.Fatal(err)
	}
	if err := store.writeSecureFile(certChainFile, []byte("data")); err == nil || !errors.Is(err, errSymlink) {
		t.Errorf("expected writeSecureFile to reject symlink, got: %v", err)
	}
}

func TestACMEIssuedChainValidation(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name      string
		configure func(*fakeACMEServer)
		wantErr   string
	}{
		{
			name:      "wrong domain",
			configure: func(ca *fakeACMEServer) { ca.issueWrongDomain = "other.example.net" },
			wantErr:   "does not match domain",
		},
		{
			name:      "already expired",
			configure: func(ca *fakeACMEServer) { ca.issueExpired = true },
			wantErr:   "already expired",
		},
		{
			name:      "corrupt PEM",
			configure: func(ca *fakeACMEServer) { ca.issueCorruptPEM = true },
			wantErr:   "chain is empty",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca := newFakeACMEServer(t, func() time.Time { return now })
			tc.configure(ca)

			m, err := NewACME(ACMEConfig{
				Domain:         "ns1.example.net",
				Directory:      ca.directoryURL(),
				AcceptTerms:    true,
				DataDir:        t.TempDir(),
				HTTPPortActive: true,
				HTTPClient:     ca.httpClient(),
				Now:            func() time.Time { return now },
				PollInterval:   5 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			httpSrv := httptest.NewServer(m.HTTPHandler())
			t.Cleanup(httpSrv.Close)
			ca.http01Target = httpSrv.URL

			err = m.Ensure(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("got err=%v, want substring %q", err, tc.wantErr)
			}
			if _, gerr := m.GetCertificate(nil); gerr == nil {
				t.Error("invalid issued certificate must not be activated")
			}
		})
	}
}

func TestACMEConcurrencyRace(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ca := newFakeACMEServer(t, func() time.Time { return now })

	m, err := NewACME(ACMEConfig{
		Domain:         "ns1.example.net",
		Directory:      ca.directoryURL(),
		AcceptTerms:    true,
		DataDir:        t.TempDir(),
		HTTPPortActive: true,
		HTTPClient:     ca.httpClient(),
		Now:            func() time.Time { return now },
		PollInterval:   5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(m.HTTPHandler())
	t.Cleanup(httpSrv.Close)
	ca.http01Target = httpSrv.URL

	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_, _ = m.GetCertificate(&tls.ClientHelloInfo{ServerName: "ns1.example.net"})
				_, _ = m.GetCertificate(&tls.ClientHelloInfo{ServerName: "ns1.example.net", SupportedProtos: []string{ALPNProto}})
				_ = m.Status()
				_ = m.Expires()
				_ = m.NeedsRenewal()
			}
		}()
	}

	if err := m.Ensure(context.Background()); err != nil {
		stop.Store(true)
		wg.Wait()
		t.Fatal(err)
	}
	stop.Store(true)
	wg.Wait()
}

func TestACMEAsyncPollingAndErrors(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	// Custom ACME server simulating:
	// - HEAD /new-nonce -> 405 Method Not Allowed (triggers GET fallback)
	// - Authorization transitioning pending -> processing -> valid with Retry-After
	// - Order transitioning processing -> valid on finalize
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(77),
		Subject:               pkix.Name{CommonName: "Async Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	authzPolls := 0
	orderPolls := 0
	var issuedCertPEM []byte

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-ok")
		switch r.URL.Path {
		case "/directory":
			writeTestJSON(t, w, acmeDirectory{
				NewNonce:   srv.URL + "/new-nonce",
				NewAccount: srv.URL + "/new-account",
				NewOrder:   srv.URL + "/new-order",
			})
		case "/new-nonce":
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/new-account":
			w.Header().Set("Location", srv.URL+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			writeTestJSON(t, w, map[string]string{"status": "valid"})
		case "/new-order":
			w.Header().Set("Location", srv.URL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			writeTestJSON(t, w, acmeOrder{
				Status:         "pending",
				Authorizations: []string{srv.URL + "/authz/1"},
				Finalize:       srv.URL + "/finalize/1",
			})
		case "/authz/1":
			mu.Lock()
			authzPolls++
			n := authzPolls
			mu.Unlock()
			status := "pending"
			if n == 2 {
				status = "processing"
				w.Header().Set("Retry-After", "0")
			} else if n >= 3 {
				status = "valid"
			}
			writeTestJSON(t, w, acmeAuthorization{
				Status:     status,
				Identifier: acmeIdentifier{Type: "dns", Value: "async.example.net"},
				Challenges: []acmeChallenge{{
					Type:   "http-01",
					URL:    srv.URL + "/chal/1",
					Token:  "asynctoken123",
					Status: status,
				}},
			})
		case "/chal/1":
			w.WriteHeader(http.StatusOK)
			writeTestJSON(t, w, map[string]string{"status": "processing"})
		case "/order/1":
			mu.Lock()
			orderPolls++
			n := orderPolls
			hasCert := len(issuedCertPEM) > 0
			mu.Unlock()
			if !hasCert {
				// Before finalize: first poll pending, second ready.
				st := "pending"
				if n >= 2 {
					st = "ready"
				}
				writeTestJSON(t, w, acmeOrder{
					Status:         st,
					Authorizations: []string{srv.URL + "/authz/1"},
					Finalize:       srv.URL + "/finalize/1",
				})
				return
			}
			// After finalize: first poll processing, next valid.
			if n == 3 {
				writeTestJSON(t, w, acmeOrder{
					Status:   "processing",
					Finalize: srv.URL + "/finalize/1",
				})
				return
			}
			writeTestJSON(t, w, acmeOrder{
				Status:      "valid",
				Finalize:    srv.URL + "/finalize/1",
				Certificate: srv.URL + "/cert/1",
			})
		case "/finalize/1":
			var jws jwsBody
			_ = json.NewDecoder(r.Body).Decode(&jws)
			raw, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var req struct{ CSR string }
			_ = json.Unmarshal(raw, &req)
			csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
			csr, _ := x509.ParseCertificateRequest(csrDER)
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(500),
				Subject:      pkix.Name{CommonName: "async.example.net"},
				NotBefore:    now.Add(-time.Minute),
				NotAfter:     now.Add(90 * 24 * time.Hour),
				DNSNames:     []string{"async.example.net"},
			}
			leafDER, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
			mu.Lock()
			issuedCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
			mu.Unlock()
			writeTestJSON(t, w, acmeOrder{
				Status:   "processing",
				Finalize: srv.URL + "/finalize/1",
			})
		case "/cert/1":
			mu.Lock()
			data := issuedCertPEM
			mu.Unlock()
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(data)
		}
	}))
	t.Cleanup(srv.Close)

	m, err := NewACME(ACMEConfig{
		Domain:       "async.example.net",
		Directory:    srv.URL + "/directory",
		AcceptTerms:  true,
		DataDir:      t.TempDir(),
		Challenge:    ChallengeHTTP01,
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return now },
		PollInterval: 2 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Ensure(context.Background()); err != nil {
		t.Fatalf("async Ensure failed: %v", err)
	}
	if m.Expires().IsZero() {
		t.Fatal("expected valid cert from async polling")
	}

	// Verify badNonce exhaustion returns error and clears nonce.
	ca := newFakeACMEServer(t, func() time.Time { return now })
	ca.forceBadNonceCount = 10 // more than maxNonceRetries
	mBad, err := NewACME(ACMEConfig{
		Domain:         "ns1.example.net",
		Directory:      ca.directoryURL(),
		AcceptTerms:    true,
		DataDir:        t.TempDir(),
		HTTPPortActive: true,
		HTTPClient:     ca.httpClient(),
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mBad.Ensure(context.Background()); err == nil || !strings.Contains(err.Error(), "badNonce") {
		t.Errorf("expected badNonce exhaustion error, got: %v", err)
	}
}

func TestACMEStoreAndHelperEdgeCases(t *testing.T) {
	// 1. Directory with loose permissions (0755) gets tightened to 0700.
	dataDir := t.TempDir()
	acmeDir := filepath.Join(dataDir, "acme")
	if err := os.MkdirAll(acmeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(acmeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := newACMEStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(st.dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("expected tightened 0700 dir, got %v (%v)", info.Mode().Perm(), err)
	}

	// 2. acme path is a regular file instead of directory.
	badData := t.TempDir()
	write(t, filepath.Join(badData, "acme"), []byte("file"))
	if _, err := newACMEStore(badData); err == nil {
		t.Error("expected error when acme path is a file")
	}

	// 3. Oversized file, non-regular file (dir) inside acmeDir.
	write(t, filepath.Join(st.dir, "big.pem"), bytes.Repeat([]byte("x"), maxFile+1))
	if _, err := st.readSecureFile("big.pem"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("expected size error, got: %v", err)
	}
	if err := os.Mkdir(filepath.Join(st.dir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := st.readSecureFile("subdir"); err == nil {
		t.Error("expected error reading directory as file")
	}
	if err := st.writeSecureFile("subdir", []byte("x")); err == nil {
		t.Error("expected error writing over directory")
	}

	// 4. Corrupted persisted metadata and cert pair are ignored gracefully on NewACME.
	corruptData := t.TempDir()
	corruptStore, err := newACMEStore(corruptData)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(corruptStore.dir, accountMetaFile), []byte("{invalid json"))
	write(t, filepath.Join(corruptStore.dir, certChainFile), []byte("bad pem"))
	write(t, filepath.Join(corruptStore.dir, certKeyFile), []byte("bad key"))
	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.example.net",
		Level:   ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewACME(ACMEConfig{
		Domain:      "ns1.example.net",
		DataDir:     corruptData,
		AcceptTerms: true,
		Logger:      logger,
	})
	if err != nil {
		t.Fatalf("NewACME should recover from corrupted cert/meta: %v", err)
	}
	if !m.NeedsRenewal() {
		t.Error("expected NeedsRenewal=true when persisted cert was corrupt")
	}
	_ = logger.Shutdown(context.Background())

	// 5. parseECDSAP256PrivateKeyPEM: SEC1 EC format works, P-384 and garbage fail.
	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1DER, err := x509.MarshalECPrivateKey(ec256)
	if err != nil {
		t.Fatal(err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
	if parsed, err := parseECDSAP256PrivateKeyPEM(sec1PEM); err != nil || parsed == nil {
		t.Errorf("expected SEC1 P-256 key to parse, got %v", err)
	}
	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384DER, _ := x509.MarshalPKCS8PrivateKey(ec384)
	if _, err := parseECDSAP256PrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384DER})); err == nil {
		t.Error("expected P-384 PKCS8 key to be rejected")
	}
	p384SEC1, _ := x509.MarshalECPrivateKey(ec384)
	if _, err := parseECDSAP256PrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: p384SEC1})); err == nil {
		t.Error("expected P-384 SEC1 key to be rejected")
	}
	if _, err := parseECDSAP256PrivateKeyPEM([]byte("not pem")); err == nil {
		t.Error("expected invalid PEM to be rejected")
	}

	// 6. JWK/JWS errors with wrong curve / nil key.
	if _, err := makeECJWK(&ec384.PublicKey); err == nil {
		t.Error("expected makeECJWK P-384 error")
	}
	if _, err := jwkThumbprint(nil); err == nil {
		t.Error("expected jwkThumbprint nil error")
	}
	if _, err := signJWS(ec384, "", "n", "https://a.test/x", nil); err == nil {
		t.Error("expected signJWS P-384 error")
	}

	// 7. acmeProblem.Error(), parseACMEProblem, parseRetryAfter, sleepContext, retryBackoff, needsRenewal.
	if got := (&acmeProblem{Type: "urn:x", Status: 400}).Error(); !strings.Contains(got, "urn:x") {
		t.Errorf("acmeProblem type-only Error = %q", got)
	}
	if got := (&acmeProblem{Status: 502}).Error(); !strings.Contains(got, "502") {
		t.Errorf("acmeProblem status-only Error = %q", got)
	}
	if p := parseACMEProblem(503, []byte("plain text")); p.Status != 503 {
		t.Errorf("parseACMEProblem plain = %+v", p)
	}
	fb := 25 * time.Millisecond
	if got := parseRetryAfter("", fb); got != fb {
		t.Errorf("empty Retry-After = %v", got)
	}
	if got := parseRetryAfter("3", fb); got != 3*time.Second {
		t.Errorf("3s Retry-After = %v", got)
	}
	if got := parseRetryAfter("999", fb); got != maxPollWait {
		t.Errorf("capped Retry-After = %v", got)
	}
	// Huge integers must be capped before multiplying by time.Second (no int64 overflow).
	for _, huge := range []string{"10000000000", "9223372036854775807", "999999999999999999999999999999"} {
		if got := parseRetryAfter(huge, fb); got != maxPollWait {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", huge, got, maxPollWait)
		}
	}
	for _, neg := range []string{"0", "-5", "-9223372036854775808", "-999999999999999999999999999999"} {
		if got := parseRetryAfter(neg, fb); got != fb {
			t.Errorf("parseRetryAfter(%q) = %v, want fallback %v", neg, got, fb)
		}
	}
	futureDate := time.Now().Add(2 * time.Second).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(futureDate, fb); got <= 0 || got > maxPollWait {
		t.Errorf("HTTP-date Retry-After = %v", got)
	}
	farFuture := time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(farFuture, fb); got != maxPollWait {
		t.Errorf("capped HTTP-date Retry-After = %v", got)
	}
	pastDate := time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(pastDate, fb); got != fb {
		t.Errorf("past HTTP-date Retry-After = %v", got)
	}
	if got := parseRetryAfter("not-a-date", fb); got != fb {
		t.Errorf("garbage Retry-After = %v", got)
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepContext(cctx, time.Second); !errors.Is(err, context.Canceled) {
		t.Errorf("sleepContext canceled = %v", err)
	}
	if err := sleepContext(context.Background(), 0); err != nil {
		t.Errorf("sleepContext zero = %v", err)
	}
	if got := retryBackoff(0, time.Second, 10*time.Second); got != time.Second {
		t.Errorf("retryBackoff(0) = %v", got)
	}
	if got := retryBackoff(10, time.Second, 10*time.Second); got != 10*time.Second {
		t.Errorf("retryBackoff(10) = %v", got)
	}
	if !needsRenewal(nil, time.Now()) {
		t.Error("needsRenewal(nil) must be true")
	}
	if !needsRenewal(&x509.Certificate{NotBefore: time.Now(), NotAfter: time.Now()}, time.Now()) {
		t.Error("needsRenewal(zero lifetime) must be true")
	}

	// 8. HTTPHandler HEAD, non-challenge path, WrapHTTPHandler(nil), and preferredChallenges variants.
	m.chalMu.Lock()
	m.httpTokens["tok1"] = "tok1.thumb"
	m.chalMu.Unlock()

	rec := httptest.NewRecorder()
	m.HTTPHandler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodHead, acmeChallengePrefix+"tok1", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "text/plain" {
		t.Errorf("HEAD challenge failed: code=%d body=%d ct=%q", rec.Code, rec.Body.Len(), rec.Header().Get("Content-Type"))
	}
	rec = httptest.NewRecorder()
	m.HTTPHandler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/other", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("non-challenge path code=%d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	m.WrapHTTPHandler(nil).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/other", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("WrapHTTPHandler(nil) code=%d, want 404", rec.Code)
	}

	// preferredChallenges combinations
	for _, tc := range []struct {
		pref  ChallengePreference
		h, hs bool
		want  []string
	}{
		{ChallengeHTTP01, false, true, []string{"http-01"}},
		{ChallengeTLSALPN01, true, false, []string{"tls-alpn-01"}},
		{ChallengeAuto, true, true, []string{"http-01", "tls-alpn-01"}},
		{ChallengeAuto, true, false, []string{"http-01"}},
		{ChallengeAuto, false, true, []string{"tls-alpn-01"}},
		{ChallengeAuto, false, false, []string{"http-01", "tls-alpn-01"}},
	} {
		tmp := &ACME{challengePref: tc.pref, httpActive: tc.h, httpsActive: tc.hs}
		got := tmp.preferredChallenges()
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("preferredChallenges(%+v) = %v, want %v", tc, got, tc.want)
		}
	}

	// validateCertChain with unexpected PEM block and invalid cert DER.
	if _, err := validateCertChain(sec1PEM, sec1PEM, "ns1.example.net", time.Now(), true); err == nil {
		t.Error("expected validateCertChain error on non-CERTIFICATE block")
	}
	badCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("corrupt der")})
	if _, err := validateCertChain(badCertPEM, sec1PEM, "ns1.example.net", time.Now(), true); err == nil {
		t.Error("expected validateCertChain error on corrupt DER")
	}
	// readLimitedBody > 1 MiB.
	if _, err := readLimitedBody(bytes.NewReader(bytes.Repeat([]byte("a"), maxACMEResponseBytes+1))); err == nil {
		t.Error("expected readLimitedBody to reject oversized body")
	}
}

func TestACMEProtocolErrorPaths(t *testing.T) {
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Directory errors: 500, invalid JSON, missing endpoints.
	mode := "500"
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			switch mode {
			case "500":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"type":"urn:err","detail":"boom"}`))
			case "badjson":
				_, _ = w.Write([]byte(`{not json`))
			case "badurl":
				writeTestJSON(t, w, acmeDirectory{
					NewNonce:   "http://insecure.example/nonce",
					NewAccount: srv.URL + "/acc",
					NewOrder:   srv.URL + "/ord",
				})
			}
		case "/nonce-500":
			w.WriteHeader(http.StatusInternalServerError)
		case "/nonce-empty":
			w.WriteHeader(http.StatusOK)
		case "/nonce-ok":
			w.Header().Set("Replay-Nonce", "n1")
			w.WriteHeader(http.StatusOK)
		case "/acc-bad-loc":
			w.Header().Set("Replay-Nonce", "n2")
			w.Header().Set("Location", "http://insecure.example/acc")
			w.WriteHeader(http.StatusCreated)
		case "/ord-invalid":
			w.Header().Set("Replay-Nonce", "n3")
			writeTestJSON(t, w, acmeOrder{
				Status: "invalid",
				Error:  &acmeProblem{Type: "urn:ietf:params:acme:error:rejectedIdentifier", Detail: "denied", Status: 400},
			})
		case "/ord-unexpected":
			w.Header().Set("Replay-Nonce", "n4")
			writeTestJSON(t, w, acmeOrder{Status: "weird"})
		case "/authz-valid":
			w.Header().Set("Replay-Nonce", "n5")
			writeTestJSON(t, w, acmeAuthorization{Status: "valid"})
		case "/authz-expired":
			w.Header().Set("Replay-Nonce", "n6")
			writeTestJSON(t, w, acmeAuthorization{Status: "expired"})
		case "/authz-badtoken":
			w.Header().Set("Replay-Nonce", "n7")
			writeTestJSON(t, w, acmeAuthorization{
				Status:     "pending",
				Challenges: []acmeChallenge{{Type: "http-01", URL: srv.URL + "/c", Token: "../bad"}},
			})
		case "/authz-nochal":
			w.Header().Set("Replay-Nonce", "n8")
			writeTestJSON(t, w, acmeAuthorization{
				Status:     "pending",
				Challenges: []acmeChallenge{{Type: "dns-01", URL: srv.URL + "/c", Token: "tok"}},
			})
		case "/cert-500":
			w.Header().Set("Replay-Nonce", "n9")
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)

	c := newACMEClient(srv.URL+"/directory", srv.Client(), time.Millisecond)

	for _, m := range []string{"500", "badjson", "badurl"} {
		mode = m
		if _, err := c.fetchDirectory(ctx); err == nil {
			t.Errorf("fetchDirectory(%s): expected error", m)
		}
	}
	if _, err := c.fetchNonce(ctx, srv.URL+"/nonce-500"); err == nil {
		t.Error("fetchNonce 500: expected error")
	}
	if _, err := c.fetchNonce(ctx, srv.URL+"/nonce-empty"); err == nil {
		t.Error("fetchNonce missing header: expected error")
	}

	dir := acmeDirectory{NewNonce: srv.URL + "/nonce-ok", NewAccount: srv.URL + "/acc-bad-loc", NewOrder: srv.URL + "/ord-invalid"}
	if _, err := c.registerAccount(ctx, dir, key, ""); err == nil {
		t.Error("registerAccount bad Location: expected error")
	}
	if _, err := c.pollOrder(ctx, dir, key, srv.URL+"/acct/1", srv.URL+"/ord-invalid", "valid"); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Errorf("pollOrder invalid: got %v", err)
	}
	if _, err := c.pollOrder(ctx, dir, key, srv.URL+"/acct/1", srv.URL+"/ord-unexpected", "valid"); err == nil {
		t.Error("pollOrder unexpected: expected error")
	}
	if _, err := c.downloadCertificate(ctx, dir, key, srv.URL+"/acct/1", srv.URL+"/cert-500"); err == nil {
		t.Error("downloadCertificate 500: expected error")
	}

	// satisfyAuthorization edge cases: already valid, expired, missing challenge, invalid token.
	mgr := &ACME{
		domain:     "ns1.example.net",
		client:     c,
		httpTokens: map[string]string{},
		alpnCerts:  map[string]*tls.Certificate{},
	}
	if err := mgr.satisfyAuthorization(ctx, dir, key, srv.URL+"/acct/1", srv.URL+"/authz-valid", "http-01", "thumb"); err != nil {
		t.Errorf("already-valid authz should succeed, got: %v", err)
	}
	if err := mgr.satisfyAuthorization(ctx, dir, key, srv.URL+"/acct/1", srv.URL+"/authz-expired", "http-01", "thumb"); err == nil {
		t.Error("expired authz: expected error")
	}
	if err := mgr.satisfyAuthorization(ctx, dir, key, srv.URL+"/acct/1", srv.URL+"/authz-badtoken", "http-01", "thumb"); err == nil {
		t.Error("bad token authz: expected error")
	}
	if err := mgr.satisfyAuthorization(ctx, dir, key, srv.URL+"/acct/1", srv.URL+"/authz-nochal", "http-01", "thumb"); err == nil {
		t.Error("missing challenge authz: expected error")
	}
	if _, err := mgr.activateChallenge("unknown", "t", "k"); err == nil {
		t.Error("activateChallenge unknown: expected error")
	}
}

func TestJWKThumbprintRFC7638CanonicalVector(t *testing.T) {
	// Independent canonical vector from RFC 7515 Appendix A.3.1 (ECDSA P-256)
	// formatted per RFC 7638 §3.2 (lexicographic members: crv, kty, x, y; no whitespace).
	const (
		xB64          = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
		yB64          = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
		canonicalJSON = `{"crv":"P-256","kty":"EC","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`
		wantThumb     = "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
	)

	// Cross-check the hardcoded constant independently from the canonical JSON string.
	sum := sha256.Sum256([]byte(canonicalJSON))
	if independent := base64.RawURLEncoding.EncodeToString(sum[:]); independent != wantThumb {
		t.Fatalf("independent RFC 7638 vector mismatch: got %q want %q", independent, wantThumb)
	}

	xb, err := base64.RawURLEncoding.DecodeString(xB64)
	if err != nil {
		t.Fatal(err)
	}
	yb, err := base64.RawURLEncoding.DecodeString(yB64)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 65)
	raw[0] = 0x04
	copy(raw[1:33], xb)
	copy(raw[33:65], yb)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		t.Fatalf("ParseUncompressedPublicKey: %v", err)
	}

	jwk, err := makeECJWK(pub)
	if err != nil {
		t.Fatalf("makeECJWK: %v", err)
	}
	gotJSON, err := json.Marshal(jwk)
	if err != nil {
		t.Fatalf("marshal ecJWK: %v", err)
	}
	if string(gotJSON) != canonicalJSON {
		t.Fatalf("canonical JWK JSON mismatch:\ngot:  %s\nwant: %s", gotJSON, canonicalJSON)
	}

	gotThumb, err := jwkThumbprint(pub)
	if err != nil {
		t.Fatalf("jwkThumbprint: %v", err)
	}
	if gotThumb != wantThumb {
		t.Fatalf("jwkThumbprint = %q, want RFC 7638 canonical vector %q", gotThumb, wantThumb)
	}
}

func TestES256SignatureZeroPadding(t *testing.T) {
	// Deterministic unit vectors where r and/or s have < 32 bytes (leading 0x00 bytes).
	short31 := new(big.Int).SetBytes(bytes.Repeat([]byte{0xab}, 31))
	full32 := new(big.Int).SetBytes(bytes.Repeat([]byte{0xcd}, 32))

	cases := []struct {
		name string
		r, s *big.Int
	}{
		{"r_31_bytes_leading_zero", short31, full32},
		{"s_31_bytes_leading_zero", full32, short31},
		{"both_single_byte", big.NewInt(1), big.NewInt(2)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sig := formatES256Signature(tc.r, tc.s)
			gotR := new(big.Int).SetBytes(sig[:32])
			gotS := new(big.Int).SetBytes(sig[32:])
			if gotR.Cmp(tc.r) != 0 {
				t.Errorf("r round-trip mismatch: got %x want %x (raw=%x)", gotR, tc.r, sig[:32])
			}
			if gotS.Cmp(tc.s) != 0 {
				t.Errorf("s round-trip mismatch: got %x want %x (raw=%x)", gotS, tc.s, sig[32:])
			}
			if len(tc.r.Bytes()) < 32 && sig[0] != 0x00 {
				t.Errorf("expected leading zero byte in r, got sig[0]=0x%02x", sig[0])
			}
			if len(tc.s.Bytes()) < 32 && sig[32] != 0x00 {
				t.Errorf("expected leading zero byte in s, got sig[32]=0x%02x", sig[32])
			}
		})
	}

	// End-to-end check on signJWS: sign until both r and s naturally produce a leading 0x00 byte,
	// verifying every single signature with ecdsa.Verify (catches copy(sig[:32], r.Bytes()) inside signJWS).
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var sawLeadingZeroR, sawLeadingZeroS bool
	for i := range 10000 {
		jwsRaw, err := signJWS(key, "https://acme.test/acct/1", fmt.Sprintf("nonce-%d", i), "https://acme.test/order", []byte(`{}`))
		if err != nil {
			t.Fatalf("signJWS(%d): %v", i, err)
		}
		var body jwsBody
		if err := json.Unmarshal(jwsRaw, &body); err != nil {
			t.Fatalf("unmarshal JWS(%d): %v", i, err)
		}
		sig, err := base64.RawURLEncoding.DecodeString(body.Signature)
		if err != nil || len(sig) != 64 {
			t.Fatalf("invalid JWS signature len=%d err=%v", len(sig), err)
		}
		if !verifyJWSES256(&key.PublicKey, body.Protected, body.Payload, body.Signature) {
			t.Fatalf("verifyJWSES256 failed on iteration %d (sig=%x)", i, sig)
		}
		if sig[0] == 0x00 {
			sawLeadingZeroR = true
		}
		if sig[32] == 0x00 {
			sawLeadingZeroS = true
		}
		if sawLeadingZeroR && sawLeadingZeroS {
			break
		}
	}
	if !sawLeadingZeroR || !sawLeadingZeroS {
		t.Fatalf("did not observe leading zero bytes in signJWS (r=%v s=%v)", sawLeadingZeroR, sawLeadingZeroS)
	}
}

func TestTLSALPN01ActiveChallengeSNIAndExclusiveALPN(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	m, err := NewACME(ACMEConfig{
		Domain:          "ns2.example.net",
		AcceptTerms:     true,
		DataDir:         t.TempDir(),
		HTTPSPortActive: true,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	alpnAddr := startTLSALPNListener(t, m)

	const keyAuth = "active-token-123.thumbprint-abc"
	cleanup, err := m.activateChallenge("tls-alpn-01", "active-token-123", keyAuth)
	if err != nil {
		t.Fatalf("activateChallenge: %v", err)
	}
	defer cleanup()

	// 1. Matching SNI + exclusive acme-tls/1 ALPN MUST succeed during active challenge.
	if err := verifyTLSALPN01(context.Background(), alpnAddr, "ns2.example.net", keyAuth); err != nil {
		t.Fatalf("expected valid TLS-ALPN-01 handshake during active challenge: %v", err)
	}

	// 2. Divergent SNI during active challenge MUST fail both in GetCertificate and over a real TLS handshake.
	if _, err := m.GetCertificate(&tls.ClientHelloInfo{
		ServerName:      "other.example.net",
		SupportedProtos: []string{ALPNProto},
	}); err == nil {
		t.Fatal("GetCertificate must reject divergent SNI during active TLS-ALPN-01 challenge")
	}
	if err := verifyTLSALPN01(context.Background(), alpnAddr, "other.example.net", keyAuth); err == nil {
		t.Fatal("TLS-ALPN-01 handshake must fail for divergent SNI during active challenge")
	}

	// 3. Empty SNI during active challenge MUST fail both in GetCertificate and over a real TLS handshake.
	if _, err := m.GetCertificate(&tls.ClientHelloInfo{
		ServerName:      "",
		SupportedProtos: []string{ALPNProto},
	}); err == nil {
		t.Fatal("GetCertificate must reject empty SNI during active TLS-ALPN-01 challenge")
	}
	emptyDialer := &tls.Dialer{
		Config: &tls.Config{
			ServerName:         "",
			NextProtos:         []string{ALPNProto},
			InsecureSkipVerify: true, //nolint:gosec // G402: testing server-side rejection of empty SNI
		},
	}
	if conn, err := emptyDialer.DialContext(context.Background(), "tcp", alpnAddr); err == nil {
		_ = conn.Close()
		t.Fatal("TLS-ALPN-01 handshake must fail for empty SNI during active challenge")
	}

	// 4. RFC 8737 §3: client advertising acme-tls/1 alongside another ALPN protocol MUST NOT receive
	// the ephemeral challenge certificate (fails when no normal cert is loaded, serves normal cert when loaded).
	for _, protos := range [][]string{{ALPNProto, "http/1.1"}, {"http/1.1", ALPNProto}} {
		if _, err := m.GetCertificate(&tls.ClientHelloInfo{
			ServerName:      "ns2.example.net",
			SupportedProtos: protos,
		}); err == nil {
			t.Errorf("GetCertificate(%v) must not serve challenge cert without exclusive ALPN", protos)
		}
	}

	// Load a normal HTTPS cert: multi-ALPN client gets the normal HTTPS cert (never the challenge cert).
	normalCertPEM, normalKeyPEM := newPair(t, now.Add(24*time.Hour))
	normalPair, err := tls.X509KeyPair(normalCertPEM, normalKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	normalPair.Leaf, err = x509.ParseCertificate(normalPair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	m.current.Store(&normalPair)

	multiDialer := &tls.Dialer{
		Config: &tls.Config{
			ServerName:         "ns2.example.net",
			NextProtos:         []string{ALPNProto, "http/1.1"},
			InsecureSkipVerify: true, //nolint:gosec // G402: inspecting served certificate directly in unit test
		},
	}
	rawConn, err := multiDialer.DialContext(context.Background(), "tcp", alpnAddr)
	if err != nil {
		t.Fatalf("multi-ALPN dial with normal cert loaded failed: %v", err)
	}
	conn, ok := rawConn.(*tls.Conn)
	if !ok {
		_ = rawConn.Close()
		t.Fatal("multi-ALPN dialer did not return *tls.Conn")
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	if state.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("multi-ALPN negotiated %q, want http/1.1", state.NegotiatedProtocol)
	}
	for _, ext := range state.PeerCertificates[0].Extensions {
		if ext.Id.Equal(oidACMEIdentifier) {
			t.Fatal("multi-ALPN handshake unexpectedly received TLS-ALPN-01 challenge certificate")
		}
	}
}

func TestACMECheckRedirectAndURLValidation(t *testing.T) {
	// Direct validateACMEURL checks for empty hostname, empty fragment '#', and query handling.
	for _, raw := range []string{
		"",
		"https://:443/directory",
		"https://acme.example.net/directory#",
		"https://acme.example.net/directory#section",
		"http://acme.example.net/directory",
		"https://user:pass@acme.example.net/directory",
	} {
		if err := validateACMEURL(raw, true); err == nil {
			t.Errorf("validateACMEURL(%q, true) should fail", raw)
		}
	}
	if err := validateACMEURL("https://acme.example.net/directory?", false); err == nil {
		t.Error("validateACMEURL with empty query '?' and allowQuery=false should fail")
	}
	if err := validateACMEURL("https://acme.example.net/directory?a=1", true); err != nil {
		t.Errorf("validateACMEURL with allowQuery=true failed unexpectedly: %v", err)
	}

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir-http":
			http.Redirect(w, r, "http://insecure.example.net/directory", http.StatusFound)
		case "/redir-creds":
			http.Redirect(w, r, "https://user:pass@acme.example.net/directory", http.StatusFound)
		case "/redir-nohost":
			http.Redirect(w, r, "https://:443/directory", http.StatusFound)
		case "/redir-loop":
			http.Redirect(w, r, srv.URL+"/redir-loop", http.StatusFound)
		case "/redir-cross-origin":
			http.Redirect(w, r, "https://other.example.net/directory", http.StatusFound)
		case "/redir-ok":
			http.Redirect(w, r, srv.URL+"/directory-ok", http.StatusFound)
		case "/directory-cross-origin":
			w.Header().Set("Content-Type", "application/json")
			writeTestJSON(t, w, acmeDirectory{
				NewNonce:   srv.URL + "/new-nonce",
				NewAccount: srv.URL + "/new-account",
				NewOrder:   "https://other.example.net/new-order",
			})
		case "/directory-ok":
			w.Header().Set("Content-Type", "application/json")
			writeTestJSON(t, w, acmeDirectory{
				NewNonce:   srv.URL + "/new-nonce",
				NewAccount: srv.URL + "/new-account",
				NewOrder:   srv.URL + "/new-order",
			})
		}
	}))
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		path    string
		wantSub string
	}{
		{"/redir-http", "must use https"},
		{"/redir-creds", "user credentials"},
		{"/redir-nohost", "include a host"},
		{"/redir-loop", "10 redirects"},
		{"/redir-cross-origin", "origin does not match"},
		{"/directory-cross-origin", "origin does not match"},
	} {
		c := newACMEClient(srv.URL+tc.path, srv.Client(), time.Millisecond)
		if _, err := c.fetchDirectory(context.Background()); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("fetchDirectory(%s): got %v, want substring %q", tc.path, err, tc.wantSub)
		}
	}

	// Same-origin matching is case-insensitive on scheme and host, and treats default :443 identically.
	cOrigin := newACMEClient("https://ACME.Example.Net/directory", nil, time.Millisecond)
	for _, okURL := range []string{
		"https://acme.example.net/acme/new-order",
		"HTTPS://ACME.EXAMPLE.NET:443/acme/new-order",
	} {
		if err := cOrigin.validateURL(okURL, true); err != nil {
			t.Errorf("validateURL(%q) failed unexpectedly: %v", okURL, err)
		}
	}
	for _, badURL := range []string{
		"https://acme.example.net:8443/acme/new-order",
		"https://evil.example.net/acme/new-order",
	} {
		if err := cOrigin.validateURL(badURL, true); err == nil || !strings.Contains(err.Error(), "origin does not match") {
			t.Errorf("validateURL(%q) = %v, want origin mismatch error", badURL, err)
		}
	}

	// Legitimate same-origin HTTPS redirect succeeds.
	cOK := newACMEClient(srv.URL+"/redir-ok", srv.Client(), time.Millisecond)
	if _, err := cOK.fetchDirectory(context.Background()); err != nil {
		t.Fatalf("legitimate HTTPS redirect failed: %v", err)
	}

	// Nil request/URL defensive check.
	if err := checkACMERedirect(nil, nil); err == nil {
		t.Error("checkACMERedirect(nil) should fail")
	}
}

func TestACMEOrderTooManyAuthorizationsAndCrossOriginAuthz(t *testing.T) {
	t.Run("rejects order exceeding maxOrderAuthorizations", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", "n-1234567890")
			switch r.URL.Path {
			case "/directory":
				writeTestJSON(t, w, acmeDirectory{
					NewNonce:   srv.URL + "/new-nonce",
					NewAccount: srv.URL + "/new-account",
					NewOrder:   srv.URL + "/new-order",
				})
			case "/new-nonce":
				w.WriteHeader(http.StatusNoContent)
			case "/new-account":
				w.Header().Set("Location", srv.URL+"/acct/1")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"status":"valid"}`))
			case "/new-order":
				authzs := make([]string, maxOrderAuthorizations+1)
				for i := range authzs {
					authzs[i] = fmt.Sprintf("%s/authz/%d", srv.URL, i)
				}
				w.Header().Set("Location", srv.URL+"/order/1")
				w.WriteHeader(http.StatusCreated)
				writeTestJSON(t, w, acmeOrder{
					Status:         "pending",
					Identifiers:    []acmeIdentifier{{Type: "dns", Value: "ns1.example.net"}},
					Authorizations: authzs,
					Finalize:       srv.URL + "/order/1/finalize",
				})
			}
		}))
		t.Cleanup(srv.Close)

		mgr, err := NewACME(ACMEConfig{
			Domain:         "ns1.example.net",
			Directory:      srv.URL + "/directory",
			AcceptTerms:    true,
			DataDir:        t.TempDir(),
			HTTPPortActive: true,
			Challenge:      ChallengeHTTP01,
			HTTPClient:     srv.Client(),
			PollInterval:   time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		err = mgr.Ensure(context.Background())
		if err == nil || !strings.Contains(err.Error(), "authorizations") {
			t.Fatalf("Ensure with %d authorizations = %v, want max authorizations error", maxOrderAuthorizations+1, err)
		}
	})

	t.Run("rejects cross-origin authorization URL in order", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", "n-1234567890")
			switch r.URL.Path {
			case "/directory":
				writeTestJSON(t, w, acmeDirectory{
					NewNonce:   srv.URL + "/new-nonce",
					NewAccount: srv.URL + "/new-account",
					NewOrder:   srv.URL + "/new-order",
				})
			case "/new-nonce":
				w.WriteHeader(http.StatusNoContent)
			case "/new-account":
				w.Header().Set("Location", srv.URL+"/acct/1")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"status":"valid"}`))
			case "/new-order":
				w.Header().Set("Location", srv.URL+"/order/1")
				w.WriteHeader(http.StatusCreated)
				writeTestJSON(t, w, acmeOrder{
					Status:         "pending",
					Identifiers:    []acmeIdentifier{{Type: "dns", Value: "ns1.example.net"}},
					Authorizations: []string{"https://evil.example.net/authz/1"},
					Finalize:       srv.URL + "/order/1/finalize",
				})
			}
		}))
		t.Cleanup(srv.Close)

		mgr, err := NewACME(ACMEConfig{
			Domain:         "ns1.example.net",
			Directory:      srv.URL + "/directory",
			AcceptTerms:    true,
			DataDir:        t.TempDir(),
			HTTPPortActive: true,
			Challenge:      ChallengeHTTP01,
			HTTPClient:     srv.Client(),
			PollInterval:   time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		err = mgr.Ensure(context.Background())
		if err == nil || !strings.Contains(err.Error(), "origin does not match") {
			t.Fatalf("Ensure with cross-origin authz = %v, want origin mismatch error", err)
		}
	})
}

func TestACMERenewNowAndAccountKeyRollover(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	ca := newFakeACMEServer(t, nowFn)
	dataDir := t.TempDir()

	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.example.net",
		Level:   ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()

	mgr, err := NewACME(ACMEConfig{
		Domain:         "ns1.example.net",
		Email:          "ops@example.net",
		Directory:      ca.directoryURL(),
		AcceptTerms:    true,
		DataDir:        dataDir,
		HTTPPortActive: true,
		Challenge:      ChallengeHTTP01,
		HTTPClient:     ca.httpClient(),
		Logger:         logger,
		Now:            nowFn,
		PollInterval:   time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Before any registration, RollAccountKey and ExportAccountKeyDER must report ErrNoACMEAccount,
	// and ExportCertKeyDER must report ErrNoCertificate.
	if _, err := mgr.RollAccountKey(context.Background()); !errors.Is(err, ErrNoACMEAccount) {
		t.Fatalf("RollAccountKey before registration = %v, want ErrNoACMEAccount", err)
	}
	if _, err := mgr.ExportAccountKeyDER(); !errors.Is(err, ErrNoACMEAccount) {
		t.Fatalf("ExportAccountKeyDER before registration = %v, want ErrNoACMEAccount", err)
	}
	if _, err := mgr.ExportCertKeyDER(); !errors.Is(err, ErrNoCertificate) {
		t.Fatalf("ExportCertKeyDER before issuance = %v, want ErrNoCertificate", err)
	}

	httpSrv := httptest.NewServer(mgr.HTTPHandler())
	t.Cleanup(httpSrv.Close)
	ca.mu.Lock()
	ca.http01Target = httpSrv.URL
	ca.mu.Unlock()

	// Issue initial certificate via Ensure.
	if err := mgr.Ensure(context.Background()); err != nil {
		t.Fatalf("initial Ensure failed: %v", err)
	}
	if mgr.NeedsRenewal() {
		t.Fatal("freshly issued certificate should not need renewal")
	}
	cert1, err := mgr.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}

	info1 := mgr.AccountInfo()
	if !info1.Enabled || info1.Directory != ca.directoryURL() || info1.Email != "ops@example.net" || info1.AccountURL == "" || info1.AccountKeyThumbprint == "" {
		t.Fatalf("unexpected AccountInfo after registration: %+v", info1)
	}

	// RenewNow must force immediate renewal even when NeedsRenewal() is false.
	mu.Lock()
	now = now.Add(2 * time.Hour)
	mu.Unlock()
	if err := mgr.RenewNow(context.Background()); err != nil {
		t.Fatalf("RenewNow failed: %v", err)
	}
	cert2, err := mgr.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate after RenewNow: %v", err)
	}
	if bytes.Equal(cert1.Certificate[0], cert2.Certificate[0]) {
		t.Fatal("RenewNow did not replace the active certificate")
	}
	ca.mu.Lock()
	ordersAfterRenew := ca.ordersCreated
	ca.mu.Unlock()
	if ordersAfterRenew != 2 {
		t.Fatalf("ordersCreated = %d, want 2", ordersAfterRenew)
	}

	// RenewNow failure must preserve cert2 and report RenewalFailing=true.
	ca.mu.Lock()
	ca.failOrders = true
	ca.mu.Unlock()
	if err := mgr.RenewNow(context.Background()); err == nil {
		t.Fatal("expected RenewNow failure when CA fails orders")
	}
	if got, _ := mgr.GetCertificate(nil); got == nil || !bytes.Equal(got.Certificate[0], cert2.Certificate[0]) {
		t.Fatal("failed RenewNow did not preserve current certificate")
	}
	if st := mgr.Status(); !st.RenewalFailing || st.LastError == "" {
		t.Fatalf("expected RenewalFailing=true after failed RenewNow, got %+v", st)
	}
	ca.mu.Lock()
	ca.failOrders = false
	ca.mu.Unlock()

	// Export account key and cert key DER.
	accDER1, err := mgr.ExportAccountKeyDER()
	if err != nil || len(accDER1) == 0 {
		t.Fatalf("ExportAccountKeyDER: err=%v len=%d", err, len(accDER1))
	}
	defer clear(accDER1)
	certKeyDER, err := mgr.ExportCertKeyDER()
	if err != nil || len(certKeyDER) == 0 {
		t.Fatalf("ExportCertKeyDER: err=%v len=%d", err, len(certKeyDER))
	}
	defer clear(certKeyDER)

	// Snapshot account.key bytes on disk before failed keyChange.
	accKeyPath := filepath.Join(dataDir, "acme", accountKeyFile)
	origDiskKey, err := os.ReadFile(accKeyPath)
	if err != nil {
		t.Fatalf("read account.key: %v", err)
	}

	// 1. CA failure during keyChange MUST keep old key intact on disk and in memory.
	ca.mu.Lock()
	ca.failKeyChange = true
	ca.mu.Unlock()
	if _, err := mgr.RollAccountKey(context.Background()); err == nil {
		t.Fatal("expected RollAccountKey to fail when CA rejects keyChange")
	}
	if got := mgr.AccountInfo().AccountKeyThumbprint; got != info1.AccountKeyThumbprint {
		t.Fatalf("thumbprint changed after failed keyChange: got %q want %q", got, info1.AccountKeyThumbprint)
	}
	afterFailDiskKey, err := os.ReadFile(accKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origDiskKey, afterFailDiskKey) {
		t.Fatal("account.key on disk was modified despite CA failure")
	}
	ca.mu.Lock()
	ca.failKeyChange = false
	// Also force a badNonce on the first keyChange attempt to test retry.
	ca.forceBadNonceCount = 1
	ca.mu.Unlock()

	// 2. Successful RFC 8555 §7.3.5 keyChange (with badNonce retry).
	newThumb, err := mgr.RollAccountKey(context.Background())
	if err != nil {
		t.Fatalf("RollAccountKey failed: %v", err)
	}
	if newThumb == "" || newThumb == info1.AccountKeyThumbprint {
		t.Fatalf("unexpected new thumbprint %q (old %q)", newThumb, info1.AccountKeyThumbprint)
	}
	if got := mgr.AccountInfo().AccountKeyThumbprint; got != newThumb {
		t.Fatalf("AccountInfo thumbprint = %q, want %q", got, newThumb)
	}
	ca.mu.Lock()
	kcCount := ca.keyChangesCompleted
	bnCount := ca.badNonceReturned
	ca.mu.Unlock()
	if kcCount != 1 {
		t.Fatalf("keyChangesCompleted = %d, want 1", kcCount)
	}
	if bnCount < 1 {
		t.Fatalf("expected badNonce retry during keyChange, badNonceReturned = %d", bnCount)
	}

	// Verify account.key on disk changed and reloads with the new thumbprint.
	newDiskKey, err := os.ReadFile(accKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(origDiskKey, newDiskKey) {
		t.Fatal("account.key on disk was not updated after successful keyChange")
	}
	reloaded, err := NewACME(ACMEConfig{
		Domain:         "ns1.example.net",
		Email:          "ops@example.net",
		Directory:      ca.directoryURL(),
		AcceptTerms:    true,
		DataDir:        dataDir,
		HTTPPortActive: true,
		Challenge:      ChallengeHTTP01,
		HTTPClient:     ca.httpClient(),
		Now:            nowFn,
		PollInterval:   time.Millisecond,
	})
	if err != nil {
		t.Fatalf("reload ACME after keyChange: %v", err)
	}
	if got := reloaded.AccountInfo().AccountKeyThumbprint; got != newThumb {
		t.Fatalf("reloaded AccountInfo thumbprint = %q, want %q", got, newThumb)
	}

	// Subsequent RenewNow must authenticate cleanly with the new account key against the CA.
	if err := mgr.RenewNow(context.Background()); err != nil {
		t.Fatalf("RenewNow after keyChange failed: %v", err)
	}

	// 3. Directory without keyChange endpoint must return a clear error.
	ca.mu.Lock()
	ca.omitKeyChange = true
	ca.mu.Unlock()
	if _, err := mgr.RollAccountKey(context.Background()); err == nil || !strings.Contains(err.Error(), "keyChange") {
		t.Fatalf("RollAccountKey without keyChange endpoint = %v, want keyChange error", err)
	}
	ca.mu.Lock()
	ca.omitKeyChange = false
	ca.mu.Unlock()
}

func TestACMEDirectoryInvalidKeyChangeURL(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/directory" {
			writeTestJSON(t, w, acmeDirectory{
				NewNonce:   srv.URL + "/new-nonce",
				NewAccount: srv.URL + "/new-account",
				NewOrder:   srv.URL + "/new-order",
				KeyChange:  "https://evil.example.net/key-change",
			})
		}
	}))
	t.Cleanup(srv.Close)

	c := newACMEClient(srv.URL+"/directory", srv.Client(), time.Millisecond)
	if _, err := c.fetchDirectory(context.Background()); err == nil || !strings.Contains(err.Error(), "keyChange") {
		t.Fatalf("fetchDirectory with cross-origin keyChange = %v, want keyChange error", err)
	}
}
