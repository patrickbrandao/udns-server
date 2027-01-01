package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
)

type acmeMockConfig struct {
	ListenAddr  string
	ControlAddr string
	TLSCertPath string
	TLSKeyPath  string
	CACertPath  string
	CAKeyPath   string
	DNSTargets  []string
	EABKID      string
	EABHMAC     string
}

type acmeMockStats struct {
	NewAccountCalls           int            `json:"new_account_calls"`
	EABVerifiedCalls          int            `json:"eab_verified_calls"`
	PQCAccountCalls           int            `json:"pqc_account_calls"`
	PQCLeafCertsIssued        int            `json:"pqc_leaf_certs_issued"`
	NewOrderCalls             int            `json:"new_order_calls"`
	OrdersByDomain            map[string]int `json:"orders_by_domain"`
	ProfilesSeen              []string       `json:"profiles_seen"`
	ReplacesSeen              []string       `json:"replaces_seen"`
	ChallengesVerified        int            `json:"challenges_verified"`
	DNSSECVerified            int            `json:"dnssec_verified"`
	SimultaneousTXTPairs      int            `json:"simultaneous_txt_pairs"`
	SimultaneousTXTSetsByFQDN map[string]int `json:"simultaneous_txt_sets_by_fqdn"`
	ARICalls                  int            `json:"ari_calls"`
	KeyChangeCalls            int            `json:"key_change_calls"`
	RevokeCalls               int            `json:"revoke_calls"`
	RevocationReasons         []string       `json:"revocation_reasons"`
	CertsIssued               int            `json:"certs_issued"`
	LastOrderDomainCount      int            `json:"last_order_domain_count"`
}

type mockACMEAuthz struct {
	id         string
	orderID    string
	domain     string
	token      string
	status     string
	chalURL    string
	accountURL string
}

type mockACMEOrder struct {
	id          string
	identifiers []cert.ACMEIdentifier
	authzIDs    []string
	status      string
	certPEM     []byte
	profile     string
	replaces    string
}

type mockACMEServer struct {
	cfg    acmeMockConfig
	caCert *x509.Certificate
	caKey  any
	eabKey []byte

	mu           sync.Mutex
	nonceSeq     int
	validNonces  map[string]bool
	acctSeq      int
	accounts     map[string][]byte // accountURL -> canonical JWK JSON
	orderSeq     int
	orders       map[string]*mockACMEOrder
	authzs       map[string]*mockACMEAuthz
	ariImmediate bool
	stats        acmeMockStats
}

func newMockACMEServer(cfg acmeMockConfig) (*mockACMEServer, error) {
	caCertRaw, err := os.ReadFile(cfg.CACertPath)
	if err != nil {
		return nil, err
	}
	caKeyRaw, err := os.ReadFile(cfg.CAKeyPath)
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(caCertRaw)
	if cb == nil {
		return nil, errors.New("decode CA cert PEM failed")
	}
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(caKeyRaw)
	if kb == nil {
		return nil, errors.New("decode CA key PEM failed")
	}
	caKey, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	var eabKey []byte
	if cfg.EABHMAC != "" {
		var derr error
		if strings.ContainsRune(cfg.EABHMAC, '=') {
			eabKey, derr = base64.URLEncoding.DecodeString(cfg.EABHMAC)
		} else {
			eabKey, derr = base64.RawURLEncoding.DecodeString(cfg.EABHMAC)
		}
		if derr != nil {
			return nil, fmt.Errorf("decode eab-hmac: %w", derr)
		}
	}
	return &mockACMEServer{
		cfg:         cfg,
		caCert:      caCert,
		caKey:       caKey,
		eabKey:      eabKey,
		validNonces: make(map[string]bool),
		accounts:    make(map[string][]byte),
		orders:      make(map[string]*mockACMEOrder),
		authzs:      make(map[string]*mockACMEAuthz),
		stats: acmeMockStats{
			OrdersByDomain:            make(map[string]int),
			SimultaneousTXTSetsByFQDN: make(map[string]int),
		},
	}, nil
}

func (m *mockACMEServer) nextNonceLocked() string {
	m.nonceSeq++
	n := fmt.Sprintf("zc-nonce-%d", m.nonceSeq)
	m.validNonces[n] = true
	return n
}

func (m *mockACMEServer) writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (m *mockACMEServer) writeProblem(w http.ResponseWriter, status int, typ, detail string) {
	type acmeProblem struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
		Status int    `json:"status"`
	}
	b, err := json.Marshal(acmeProblem{Type: typ, Detail: detail, Status: status})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (m *mockACMEServer) verifyJWS(w http.ResponseWriter, r *http.Request) (cert.JWSHeader, []byte, []byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return cert.JWSHeader{}, nil, nil, false
	}
	var env struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid JWS")
		return cert.JWSHeader{}, nil, nil, false
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid protected header")
		return cert.JWSHeader{}, nil, nil, false
	}
	var peek cert.JWSHeader
	if err := json.Unmarshal(hdrRaw, &peek); err != nil {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid protected JSON")
		return cert.JWSHeader{}, nil, nil, false
	}

	m.mu.Lock()
	nextNonce := m.nextNonceLocked()
	w.Header().Set("Replay-Nonce", nextNonce)
	if !m.validNonces[peek.Nonce] {
		m.mu.Unlock()
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badNonce", "bad nonce")
		return cert.JWSHeader{}, nil, nil, false
	}
	delete(m.validNonces, peek.Nonce)

	var expectedJWK []byte
	if peek.KID != "" {
		expectedJWK = bytes.Clone(m.accounts[peek.KID])
	} else {
		expectedJWK = bytes.Clone(peek.JWK)
	}
	m.mu.Unlock()

	if len(expectedJWK) == 0 {
		m.writeProblem(w, http.StatusUnauthorized, "urn:ietf:params:acme:error:accountDoesNotExist", "unknown account")
		return cert.JWSHeader{}, nil, nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid JWS signature")
		return cert.JWSHeader{}, nil, nil, false
	}
	if err := verifyJWKSignature(peek.Alg, expectedJWK, []byte(env.Protected+"."+env.Payload), sig); err != nil {
		m.writeProblem(w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", err.Error())
		return cert.JWSHeader{}, nil, nil, false
	}
	var payload []byte
	if env.Payload != "" {
		payload, err = base64.RawURLEncoding.DecodeString(env.Payload)
		if err != nil {
			m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid JWS payload")
			return cert.JWSHeader{}, nil, nil, false
		}
	}
	return peek, payload, expectedJWK, true
}

func (m *mockACMEServer) baseURL(r *http.Request) string {
	return "https://" + r.Host
}

func (m *mockACMEServer) serveACME(w http.ResponseWriter, r *http.Request) {
	base := m.baseURL(r)
	switch {
	case r.URL.Path == "/healthz":
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	case r.URL.Path == "/directory" || r.URL.Path == "/eab/directory" || r.URL.Path == "/pqc/directory":
		prefix := ""
		reqEAB := false
		caaIDs := []string{"acme.zonecerts.test"}
		switch r.URL.Path {
		case "/eab/directory":
			prefix = "/eab"
			reqEAB = true
		case "/pqc/directory":
			prefix = "/pqc"
		}
		m.writeJSON(w, http.StatusOK, map[string]any{
			"newNonce":    base + "/new-nonce",
			"newAccount":  base + prefix + "/new-account",
			"newOrder":    base + "/new-order",
			"revokeCert":  base + "/revoke-cert",
			"keyChange":   base + "/key-change",
			"renewalInfo": base + "/ari",
			"meta": map[string]any{
				"caaIdentities":           caaIDs,
				"externalAccountRequired": reqEAB,
				"profiles": map[string]string{
					"classic":    base + "/profiles/classic",
					"shortlived": base + "/profiles/shortlived",
				},
			},
		})
	case r.URL.Path == "/new-nonce":
		m.mu.Lock()
		n := m.nextNonceLocked()
		m.mu.Unlock()
		w.Header().Set("Replay-Nonce", n)
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/new-account" || r.URL.Path == "/eab/new-account" || r.URL.Path == "/pqc/new-account":
		m.handleNewAccount(w, r, strings.HasPrefix(r.URL.Path, "/eab/"))
	case r.URL.Path == "/new-order":
		m.handleNewOrder(w, r)
	case strings.HasPrefix(r.URL.Path, "/authz/"):
		m.handleAuthz(w, r)
	case strings.HasPrefix(r.URL.Path, "/chal/"):
		m.handleChallenge(w, r)
	case strings.HasPrefix(r.URL.Path, "/order/"):
		m.handleOrder(w, r)
	case strings.HasPrefix(r.URL.Path, "/finalize/"):
		m.handleFinalize(w, r)
	case strings.HasPrefix(r.URL.Path, "/cert/"):
		m.handleCert(w, r)
	case strings.HasPrefix(r.URL.Path, "/ari/"):
		m.handleARI(w, r)
	case r.URL.Path == "/key-change":
		m.handleKeyChange(w, r)
	case r.URL.Path == "/revoke-cert":
		m.handleRevokeCert(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (m *mockACMEServer) handleNewAccount(w http.ResponseWriter, r *http.Request, requireEAB bool) {
	hdr, payload, jwkBytes, ok := m.verifyJWS(w, r)
	if !ok {
		return
	}
	var req struct {
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	_ = json.Unmarshal(payload, &req)
	if requireEAB && len(req.ExternalAccountBinding) == 0 {
		m.writeProblem(w, http.StatusForbidden, "urn:ietf:params:acme:error:externalAccountRequired", "EAB required")
		return
	}
	eabOK := false
	if len(req.ExternalAccountBinding) > 0 {
		eabHdr, eabPayload, err := cert.VerifyJWSEAB(req.ExternalAccountBinding, m.eabKey)
		if err != nil || eabHdr.KID != m.cfg.EABKID || !bytes.Equal(eabPayload, hdr.JWK) {
			m.writeProblem(w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", "invalid EAB HS256 binding")
			return
		}
		eabOK = true
	}

	m.mu.Lock()
	m.acctSeq++
	accURL := fmt.Sprintf("%s/acct/%d", m.baseURL(r), m.acctSeq)
	m.accounts[accURL] = bytes.Clone(jwkBytes)
	m.stats.NewAccountCalls++
	if eabOK {
		m.stats.EABVerifiedCalls++
	}
	if strings.HasPrefix(hdr.Alg, "ML-DSA-") {
		m.stats.PQCAccountCalls++
	}
	m.mu.Unlock()

	w.Header().Set("Location", accURL)
	m.writeJSON(w, http.StatusCreated, map[string]any{"status": "valid"})
}

func (m *mockACMEServer) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	hdr, payload, _, ok := m.verifyJWS(w, r)
	if !ok {
		return
	}
	var req struct {
		Identifiers []cert.ACMEIdentifier `json:"identifiers"`
		Profile     string                `json:"profile"`
		Replaces    string                `json:"replaces"`
	}
	if err := json.Unmarshal(payload, &req); err != nil || len(req.Identifiers) == 0 {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "missing identifiers")
		return
	}
	base := m.baseURL(r)

	m.mu.Lock()
	m.orderSeq++
	oid := fmt.Sprintf("ord-%d", m.orderSeq)
	m.stats.NewOrderCalls++
	m.stats.LastOrderDomainCount = len(req.Identifiers)
	if req.Profile != "" && !slices.Contains(m.stats.ProfilesSeen, req.Profile) {
		m.stats.ProfilesSeen = append(m.stats.ProfilesSeen, req.Profile)
	}
	if req.Replaces != "" {
		m.stats.ReplacesSeen = append(m.stats.ReplacesSeen, req.Replaces)
	}
	authzURLs := make([]string, 0, len(req.Identifiers))
	authzIDs := make([]string, 0, len(req.Identifiers))
	for i, id := range req.Identifiers {
		dom := strings.ToLower(strings.TrimSuffix(id.Value, "."))
		m.stats.OrdersByDomain[dom]++
		aid := fmt.Sprintf("%s-a%d", oid, i+1)
		tokBytes := make([]byte, 16)
		_, _ = rand.Read(tokBytes)
		tok := base64.RawURLEncoding.EncodeToString(tokBytes)
		m.authzs[aid] = &mockACMEAuthz{
			id:         aid,
			orderID:    oid,
			domain:     dom,
			token:      tok,
			status:     "pending",
			chalURL:    base + "/chal/" + aid,
			accountURL: hdr.KID,
		}
		authzIDs = append(authzIDs, aid)
		authzURLs = append(authzURLs, base+"/authz/"+aid)
	}
	m.orders[oid] = &mockACMEOrder{
		id:          oid,
		identifiers: req.Identifiers,
		authzIDs:    authzIDs,
		status:      "pending",
		profile:     req.Profile,
		replaces:    req.Replaces,
	}
	m.mu.Unlock()

	w.Header().Set("Location", base+"/order/"+oid)
	m.writeJSON(w, http.StatusCreated, map[string]any{
		"status":         "pending",
		"expires":        time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"identifiers":    req.Identifiers,
		"authorizations": authzURLs,
		"finalize":       base + "/finalize/" + oid,
		"profile":        req.Profile,
	})
}

func (m *mockACMEServer) handleAuthz(w http.ResponseWriter, r *http.Request) {
	if _, _, _, ok := m.verifyJWS(w, r); !ok {
		return
	}
	aid := strings.TrimPrefix(r.URL.Path, "/authz/")
	m.mu.Lock()
	az := m.authzs[aid]
	m.mu.Unlock()
	if az == nil {
		http.NotFound(w, r)
		return
	}
	m.writeJSON(w, http.StatusOK, map[string]any{
		"status":     az.status,
		"identifier": map[string]any{"type": "dns", "value": az.domain},
		"challenges": []map[string]any{
			{
				"type":   "dns-01",
				"url":    az.chalURL,
				"token":  az.token,
				"status": az.status,
			},
		},
	})
}

func (m *mockACMEServer) handleChallenge(w http.ResponseWriter, r *http.Request) {
	_, _, jwkBytes, ok := m.verifyJWS(w, r)
	if !ok {
		return
	}
	aid := strings.TrimPrefix(r.URL.Path, "/chal/")
	// Compute expected dns-01 TXT value from the caller's JWK thumbprint (RFC 7638 / RFC 9964).
	thumb, err := jwkThumbprintFromBytes(jwkBytes)
	if err != nil {
		m.writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", err.Error())
		return
	}

	m.mu.Lock()
	az := m.authzs[aid]
	if az == nil {
		m.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	fqdn, wantTXT := cert.ComputeDNS01Record(az.domain, az.token, thumb)
	expectedDigests := []string{wantTXT}
	if ord := m.orders[az.orderID]; ord != nil {
		for _, sibID := range ord.authzIDs {
			sib := m.authzs[sibID]
			if sib == nil || sib.id == az.id {
				continue
			}
			sibFQDN, sibTXT := cert.ComputeDNS01Record(sib.domain, sib.token, thumb)
			if strings.EqualFold(sibFQDN, fqdn) && !slices.Contains(expectedDigests, sibTXT) {
				expectedDigests = append(expectedDigests, sibTXT)
			}
		}
	}
	m.mu.Unlock()

	// Perform REAL DNS TXT verification (DO=1) against configured udns-server targets!
	// When sibling authorizations share the same _acme-challenge.<zone> FQDN (e.g. apex + wildcard),
	// ALL sibling digests MUST coexist simultaneously in the same DNS RRset!
	if len(m.cfg.DNSTargets) > 0 {
		verified := false
		sawRRSIG := false
		txtCount := 0
		for _, target := range m.cfg.DNSTargets {
			vals, hasRRSIG, qerr := queryTXTWireDO(r.Context(), target, fqdn)
			if qerr != nil {
				continue
			}
			allPresent := true
			for _, want := range expectedDigests {
				if !slices.Contains(vals, want) {
					allPresent = false
					break
				}
			}
			if allPresent {
				verified = true
				sawRRSIG = sawRRSIG || hasRRSIG
				if len(vals) > txtCount {
					txtCount = len(vals)
				}
			}
		}
		if !verified {
			m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:incorrectResponse",
				fmt.Sprintf("expected all %d sibling dns-01 TXT digest(s) simultaneously at %s (including %q)", len(expectedDigests), fqdn, wantTXT))
			return
		}
		m.mu.Lock()
		m.stats.ChallengesVerified++
		if sawRRSIG {
			m.stats.DNSSECVerified++
		}
		if len(expectedDigests) >= 2 {
			m.stats.SimultaneousTXTPairs++
			fqdnKey := strings.ToLower(fqdn)
			if txtCount > m.stats.SimultaneousTXTSetsByFQDN[fqdnKey] {
				m.stats.SimultaneousTXTSetsByFQDN[fqdnKey] = txtCount
			}
		}
		m.mu.Unlock()
	}

	m.mu.Lock()
	az.status = "valid"
	for _, ord := range m.orders {
		if !slices.Contains(ord.authzIDs, aid) {
			continue
		}
		allValid := true
		for _, id := range ord.authzIDs {
			if m.authzs[id] == nil || m.authzs[id].status != "valid" {
				allValid = false
				break
			}
		}
		if allValid && ord.status == "pending" {
			ord.status = "ready"
		}
	}
	m.mu.Unlock()

	m.writeJSON(w, http.StatusOK, map[string]any{
		"type":   "dns-01",
		"url":    az.chalURL,
		"token":  az.token,
		"status": "valid",
	})
}

func (m *mockACMEServer) handleOrder(w http.ResponseWriter, r *http.Request) {
	if _, _, _, ok := m.verifyJWS(w, r); !ok {
		return
	}
	oid := strings.TrimPrefix(r.URL.Path, "/order/")
	base := m.baseURL(r)
	m.mu.Lock()
	ord := m.orders[oid]
	m.mu.Unlock()
	if ord == nil {
		http.NotFound(w, r)
		return
	}
	resp := map[string]any{
		"status":      ord.status,
		"identifiers": ord.identifiers,
		"finalize":    base + "/finalize/" + oid,
	}
	if ord.status == "valid" {
		resp["certificate"] = base + "/cert/" + oid
	}
	m.writeJSON(w, http.StatusOK, resp)
}

func (m *mockACMEServer) handleFinalize(w http.ResponseWriter, r *http.Request) {
	_, payload, _, ok := m.verifyJWS(w, r)
	if !ok {
		return
	}
	oid := strings.TrimPrefix(r.URL.Path, "/finalize/")
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "invalid finalize JSON")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "invalid CSR base64")
		return
	}
	parsedCSR, err := cert.VerifyAsymmetricCSR(csrDER)
	if err != nil {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "CSR verification failed: "+err.Error())
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "x509 parse CSR failed: "+err.Error())
		return
	}

	m.mu.Lock()
	ord := m.orders[oid]
	if ord == nil {
		m.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	m.orderSeq++
	serial := big.NewInt(int64(1000 + m.orderSeq))
	domains := make([]string, 0, len(ord.identifiers))
	for _, id := range ord.identifiers {
		domains = append(domains, id.Value)
	}
	m.mu.Unlock()

	now := time.Now().UTC()
	leafTmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: domains[0]},
		DNSNames:       domains,
		NotBefore:      now.Add(-time.Minute),
		NotAfter:       now.Add(90 * 24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AuthorityKeyId: m.caCert.SubjectKeyId,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, m.caCert, csr.PublicKey, m.caKey)
	if err != nil {
		m.writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", err.Error())
		return
	}
	chain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.caCert.Raw})...,
	)

	m.mu.Lock()
	ord.certPEM = chain
	ord.status = "valid"
	m.stats.CertsIssued++
	if strings.HasPrefix(string(parsedCSR.Algorithm), "ml-dsa-") {
		m.stats.PQCLeafCertsIssued++
	}
	m.mu.Unlock()

	base := m.baseURL(r)
	m.writeJSON(w, http.StatusOK, map[string]any{
		"status":      "valid",
		"identifiers": ord.identifiers,
		"finalize":    base + "/finalize/" + oid,
		"certificate": base + "/cert/" + oid,
	})
}

func (m *mockACMEServer) handleCert(w http.ResponseWriter, r *http.Request) {
	if _, _, _, ok := m.verifyJWS(w, r); !ok {
		return
	}
	oid := strings.TrimPrefix(r.URL.Path, "/cert/")
	m.mu.Lock()
	ord := m.orders[oid]
	m.mu.Unlock()
	if ord == nil || len(ord.certPEM) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ord.certPEM)
}

func (m *mockACMEServer) handleARI(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	m.stats.ARICalls++
	imm := m.ariImmediate
	m.mu.Unlock()

	now := time.Now().UTC()
	start := now.Add(60 * 24 * time.Hour)
	end := start.Add(48 * time.Hour)
	if imm {
		start = now.Add(-5 * time.Minute)
		end = now.Add(-1 * time.Minute)
	}
	w.Header().Set("Retry-After", "60")
	m.writeJSON(w, http.StatusOK, map[string]any{
		"suggestedWindow": map[string]any{
			"start": start.Format(time.RFC3339),
			"end":   end.Format(time.RFC3339),
		},
		"explanationURL": "https://acme.zonecerts.test/ari-info",
	})
}

func (m *mockACMEServer) handleKeyChange(w http.ResponseWriter, r *http.Request) {
	hdr, payload, _, ok := m.verifyJWS(w, r)
	if !ok {
		return
	}
	innerHdr, innerPayload, err := cert.VerifyJWS(payload, nil)
	if err != nil || innerHdr.Nonce != "" || len(innerHdr.JWK) == 0 {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid inner keyChange JWS")
		return
	}
	var inner struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}
	if err := json.Unmarshal(innerPayload, &inner); err != nil || inner.Account != hdr.KID || len(inner.OldKey) == 0 {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "account or oldKey missing in keyChange")
		return
	}
	oldThumb, err := jwkThumbprintFromBytes(inner.OldKey)
	if err != nil {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid oldKey in keyChange")
		return
	}
	m.mu.Lock()
	storedJWK := bytes.Clone(m.accounts[hdr.KID])
	storedThumb, terr := jwkThumbprintFromBytes(storedJWK)
	if terr != nil || storedThumb == "" || oldThumb != storedThumb {
		m.mu.Unlock()
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "oldKey mismatch in keyChange")
		return
	}
	m.accounts[hdr.KID] = bytes.Clone(innerHdr.JWK)
	m.stats.KeyChangeCalls++
	m.mu.Unlock()

	m.writeJSON(w, http.StatusOK, map[string]any{"status": "valid"})
}

func (m *mockACMEServer) handleRevokeCert(w http.ResponseWriter, r *http.Request) {
	_, payload, _, ok := m.verifyJWS(w, r)
	if !ok {
		return
	}
	var req struct {
		Certificate string `json:"certificate"`
		Reason      int    `json:"reason"`
	}
	if err := json.Unmarshal(payload, &req); err != nil || req.Certificate == "" {
		m.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid revokeCert payload")
		return
	}
	m.mu.Lock()
	m.stats.RevokeCalls++
	m.stats.RevocationReasons = append(m.stats.RevocationReasons, fmt.Sprintf("%d", req.Reason))
	m.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (m *mockACMEServer) serveControl(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	case "/control/stats":
		m.mu.Lock()
		cp := m.stats
		cp.OrdersByDomain = make(map[string]int, len(m.stats.OrdersByDomain))
		for k, v := range m.stats.OrdersByDomain {
			cp.OrdersByDomain[k] = v
		}
		cp.SimultaneousTXTSetsByFQDN = make(map[string]int, len(m.stats.SimultaneousTXTSetsByFQDN))
		for k, v := range m.stats.SimultaneousTXTSetsByFQDN {
			cp.SimultaneousTXTSetsByFQDN[k] = v
		}
		cp.ProfilesSeen = slices.Clone(m.stats.ProfilesSeen)
		cp.ReplacesSeen = slices.Clone(m.stats.ReplacesSeen)
		cp.RevocationReasons = slices.Clone(m.stats.RevocationReasons)
		m.mu.Unlock()
		m.writeJSON(w, http.StatusOK, cp)
	case "/control/ari-immediate":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Immediate bool `json:"immediate"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		m.ariImmediate = req.Immediate
		m.mu.Unlock()
		m.writeJSON(w, http.StatusOK, map[string]any{"immediate": req.Immediate})
	default:
		http.NotFound(w, r)
	}
}

func serveMockACME(ctx context.Context, cfg acmeMockConfig, out io.Writer) error {
	m, err := newMockACMEServer(cfg)
	if err != nil {
		return err
	}
	srvCert, err := tls.LoadX509KeyPair(cfg.TLSCertPath, cfg.TLSKeyPath)
	if err != nil {
		return err
	}

	var lc net.ListenConfig
	acmeLn, err := lc.Listen(ctx, "tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(acmeLn, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
	})
	acmeHTTP := &http.Server{Handler: http.HandlerFunc(m.serveACME), ReadHeaderTimeout: 10 * time.Second}

	ctrlLn, err := lc.Listen(ctx, "tcp", cfg.ControlAddr)
	if err != nil {
		_ = tlsLn.Close()
		return err
	}
	ctrlHTTP := &http.Server{Handler: http.HandlerFunc(m.serveControl), ReadHeaderTimeout: 10 * time.Second}

	go func() {
		<-ctx.Done()
		sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = acmeHTTP.Shutdown(sCtx)
		_ = ctrlHTTP.Shutdown(sCtx)
	}()

	errCh := make(chan error, 2)
	go func() {
		if e := ctrlHTTP.Serve(ctrlLn); e != nil && !errors.Is(e, http.ErrServerClosed) {
			errCh <- e
			return
		}
		errCh <- nil
	}()
	_, _ = fmt.Fprintf(out, "zonecerts: ACME mock listening on https://%s (control http://%s)\n", tlsLn.Addr(), ctrlLn.Addr())
	if e := acmeHTTP.Serve(tlsLn); e != nil && !errors.Is(e, http.ErrServerClosed) {
		return e
	}
	return <-errCh
}

func jwkThumbprintFromBytes(jwkJSON []byte) (string, error) {
	var m map[string]string
	if err := json.Unmarshal(jwkJSON, &m); err != nil {
		return "", err
	}
	kty := m["kty"]
	var canon string
	switch kty {
	case "EC":
		canon = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, m["crv"], m["x"], m["y"])
	case "RSA":
		canon = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, m["e"], m["n"])
	case "OKP":
		canon = fmt.Sprintf(`{"crv":%q,"kty":"OKP","x":%q}`, m["crv"], m["x"])
	case "AKP":
		canon = fmt.Sprintf(`{"alg":%q,"kty":"AKP","pub":%q}`, m["alg"], m["pub"])
	default:
		return "", fmt.Errorf("unsupported JWK kty %q", kty)
	}
	sum := sha256Sum([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// queryTXTWireDO sends a real DNS UDP query with EDNS0 DO=1 to target and returns TXT string values
// and whether an RRSIG record was returned in the Answer section.
func queryTXTWireDO(ctx context.Context, target, fqdn string) ([]string, bool, error) {
	name, err := dns.ParseName(fqdn)
	if err != nil {
		return nil, false, err
	}
	var qbuf [512]byte
	var b dns.Builder
	b.Reset(qbuf[:], dns.Header{ID: 0x4242, RecursionDesired: false})
	if err := b.SetEDNS(dns.EDNS{UDPSize: 4096, DO: true}); err != nil {
		return nil, false, err
	}
	if err := b.AddQuestion(dns.Question{Name: name, Type: dns.TypeTXT, Class: dns.ClassIN}); err != nil {
		return nil, false, err
	}
	wireQ, err := b.Finish()
	if err != nil {
		return nil, false, err
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", target)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(wireQ); err != nil {
		return nil, false, err
	}
	respBuf := make([]byte, 4096)
	n, err := conn.Read(respBuf)
	if err != nil {
		return nil, false, err
	}
	var msg dns.Message
	if err := msg.Unpack(respBuf[:n]); err != nil {
		return nil, false, err
	}
	if msg.Header.RCode != dns.RCodeNoError {
		return nil, false, fmt.Errorf("DNS rcode %s", msg.Header.RCode)
	}
	var vals []string
	hasRRSIG := false
	for rec := range msg.Records(dns.SectionAnswer) {
		switch rec.Type {
		case dns.TypeTXT:
			vals = append(vals, decodeTXTRData(rec.Data))
		case dns.TypeRRSIG:
			hasRRSIG = true
		}
	}
	return vals, hasRRSIG, nil
}

func verifyJWKSignature(alg string, jwkJSON, signingInput, sig []byte) error {
	var m map[string]string
	if err := json.Unmarshal(jwkJSON, &m); err != nil {
		return err
	}
	switch alg {
	case "ES256", "ES384":
		xb, err := base64.RawURLEncoding.DecodeString(m["x"])
		if err != nil {
			return err
		}
		yb, err := base64.RawURLEncoding.DecodeString(m["y"])
		if err != nil {
			return err
		}
		curve := elliptic.P256()
		var digest []byte
		if alg == "ES384" {
			curve = elliptic.P384()
			h := sha512.Sum384(signingInput)
			digest = h[:]
		} else {
			h := sha256.Sum256(signingInput)
			digest = h[:]
		}
		sz := (curve.Params().BitSize + 7) / 8
		if len(sig) != 2*sz {
			return errors.New("bad ECDSA JWS signature length")
		}
		if len(xb) > sz || len(yb) > sz {
			return errors.New("bad ECDSA JWK coordinate length")
		}
		uncompressed := make([]byte, 1+2*sz)
		uncompressed[0] = 0x04
		copy(uncompressed[1+sz-len(xb):1+sz], xb)
		copy(uncompressed[1+2*sz-len(yb):], yb)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return fmt.Errorf("parse ECDSA JWK public key: %w", err)
		}
		if !ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:sz]), new(big.Int).SetBytes(sig[sz:])) {
			return errors.New("ECDSA JWS signature mismatch")
		}
		return nil
	case "RS256":
		nb, err := base64.RawURLEncoding.DecodeString(m["n"])
		if err != nil {
			return err
		}
		eb, err := base64.RawURLEncoding.DecodeString(m["e"])
		if err != nil {
			return err
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig)
	case "EdDSA":
		xb, err := base64.RawURLEncoding.DecodeString(m["x"])
		if err != nil {
			return err
		}
		if !ed25519.Verify(ed25519.PublicKey(xb), signingInput, sig) {
			return errors.New("Ed25519 JWS signature mismatch")
		}
		return nil
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		pubBytes, err := base64.RawURLEncoding.DecodeString(m["pub"])
		if err != nil {
			return err
		}
		var params mldsa.Parameters
		switch alg {
		case "ML-DSA-44":
			params = mldsa.MLDSA44()
		case "ML-DSA-65":
			params = mldsa.MLDSA65()
		case "ML-DSA-87":
			params = mldsa.MLDSA87()
		}
		pk, err := mldsa.NewPublicKey(params, pubBytes)
		if err != nil {
			return err
		}
		return mldsa.Verify(pk, signingInput, sig, nil)
	default:
		return fmt.Errorf("unsupported JWS alg %q", alg)
	}
}

func decodeTXTRData(rdata []byte) string {
	var out strings.Builder
	for i := 0; i < len(rdata); {
		l := int(rdata[i])
		i++
		if i+l > len(rdata) {
			break
		}
		out.Write(rdata[i : i+l])
		i += l
	}
	return out.String()
}
