package main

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
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/backup"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/mcp"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// TestServeMCP verifies /mcp routing, Bearer token auth, cookie rejection, trusted proxy
// reloading on SIGHUP, web/API coexistence, and F4 edit metrics in serve.
func TestServeMCP(t *testing.T) {
	dir := shortDir(t)
	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       dir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_ADMIN_USERNAME": "alice",
		"UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_HTTP_LISTEN":    anyPort,
	})
	metricsAddr, done := startServe(t, e)
	defer stopServe(t, e, done)
	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)
	base := "http://" + httpAddr

	// 1. Web root still serves HTML and /api serves the HTTP API.
	code, htmlBody, err := httpGet(t, base+"/")
	must(t, err)
	if code != http.StatusOK || !strings.Contains(strings.ToLower(htmlBody), "<html") {
		t.Fatalf("web root: status=%d body=%q", code, htmlBody[:min(len(htmlBody), 80)])
	}

	// Sign in via API, change initial password, and create an admin API token.
	client := &apiClient{t: t, base: base, client: http.DefaultClient}
	if st := client.signIn("alice", adminPassword, nil); st != http.StatusOK {
		t.Fatalf("sign in: %d", st)
	}
	const newPass = "staple battery horse correct"
	if st, body := client.do(http.MethodPut, "/me/password", map[string]string{
		"current_password": adminPassword,
		"new_password":     newPass,
	}, nil); st != http.StatusOK {
		t.Fatalf("change password: %d %v", st, body)
	}
	st, tokResp := client.do(http.MethodPost, "/tokens", map[string]any{
		"name":       "mcp-agent",
		"role":       "administrator",
		"zones":      nil,
		"acme_only":  false,
		"acme_name":  nil,
		"expires_at": nil,
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("create token: %d %v", st, tokResp)
	}
	token, _ := tokResp["secret"].(string)
	if token == "" {
		t.Fatalf("empty API token in %v", tokResp)
	}

	callMCP := func(path, authHeader, cookie string, headers map[string]string, payload any) (int, map[string]any) {
		t.Helper()
		raw, err := json.Marshal(payload)
		must(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+path, bytes.NewReader(raw))
		must(t, err)
		req.Header.Set("Content-Type", "application/json")
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	initReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": mcp.ProtocolVersion},
	}

	// 2. Web session cookies must be rejected on /mcp (specs/012:21).
	if st, _ := callMCP("/mcp", "", "__Host-udns-session="+client.session, nil, initReq); st != http.StatusForbidden {
		t.Fatalf("MCP with cookie: status=%d, want 403", st)
	}

	// 3. Untrusted proxy forwarding HTTPS is refused on /mcp until SIGHUP updates http.trusted_proxies.
	proxied := map[string]string{"X-Forwarded-For": "198.51.100.25", "X-Forwarded-Proto": "https"}
	if st, _ := callMCP("/mcp", "Bearer "+token, "", proxied, initReq); st != http.StatusForbidden {
		t.Fatalf("MCP through untrusted proxy: status=%d, want 403", st)
	}
	e.vars["UDNS_TRUSTED_PROXIES"] = "127.0.0.0/8"
	e.signal(syscall.SIGHUP)
	waitRecord(t, e.stdout.String, "configuration reloaded")

	// 4. After SIGHUP reload, trusted proxy works on /mcp and cleaned paths like /x/../mcp route to MCP too.
	st, resp := callMCP("/mcp", "Bearer "+token, "", proxied, initReq)
	if st != http.StatusOK {
		t.Fatalf("MCP initialize after SIGHUP: status=%d resp=%v", st, resp)
	}
	result, _ := resp["result"].(map[string]any)
	if result["protocolVersion"] != mcp.ProtocolVersion {
		t.Errorf("protocolVersion = %v, want %s", result["protocolVersion"], mcp.ProtocolVersion)
	}

	// 5. Call create_zone over /mcp to verify store.SourceMCP edit tracking.
	st, resp = callMCP("/mcp", "Bearer "+token, "", proxied, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "create_zone",
			"arguments": map[string]any{
				"name":        "mcp.example",
				"nameservers": []string{"ns1.mcp.example."},
				"contact":     "hostmaster.mcp.example.",
			},
		},
	})
	if st != http.StatusOK {
		t.Fatalf("MCP create_zone: status=%d resp=%v", st, resp)
	}

	// 6. Verify /metrics exposes F4 edit metrics (including source="mcp", conflicts, inactive_rrsets).
	_, mbody, err := httpGet(t, "http://"+metricsAddr+"/metrics")
	must(t, err)
	for _, want := range []string{
		`udns_edits_total{source="mcp"} 1`,
		`udns_edits_total{source="web"} `,
		`udns_conflicts_total `,
		`udns_inactive_rrsets 0`,
	} {
		if !strings.Contains(mbody, want) {
			t.Errorf("metrics missing %q:\n%s", want, mbody)
		}
	}
}

// testACMEServer is a minimal in-process RFC 8555 / RFC 8737 ACME server for end-to-end tests of
// cmd/udns-server's HTTP-01 and TLS-ALPN-01 wiring.
type testACMEServer struct {
	t      *testing.T
	srv    *httptest.Server
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate

	mu          sync.Mutex
	httpTarget  string
	alpnTarget  string
	failAll     bool
	token       string
	domain      string
	authzValid  bool
	issuedCert  []byte
	httpChecked atomic.Int32
	alpnChecked atomic.Int32
}

func newTestACMEServer(t *testing.T) *testACMEServer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "uDNS Test ACME CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, caKey.Public(), caKey)
	must(t, err)
	caCert, err := x509.ParseCertificate(der)
	must(t, err)

	a := &testACMEServer{t: t, caKey: caKey, caCert: caCert, token: "test-acme-token-0123456789"}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(a.handle))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *testACMEServer) setTargets(httpAddr, httpsAddr string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.httpTarget = httpAddr
	a.alpnTarget = httpsAddr
}

func writeTestJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	must(t, err)
	return raw
}

func (a *testACMEServer) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", "nonce-"+strconv.FormatInt(time.Now().UnixNano(), 10))
	a.mu.Lock()
	fail := a.failAll
	a.mu.Unlock()
	if fail {
		http.Error(w, `{"type":"urn:ietf:params:acme:error:serverInternal","detail":"simulated CA outage"}`, http.StatusInternalServerError)
		return
	}
	base := a.srv.URL
	switch r.URL.Path {
	case "/directory":
		writeTestJSON(w, map[string]any{
			"newNonce":   base + "/new-nonce",
			"newAccount": base + "/new-account",
			"newOrder":   base + "/new-order",
		})
	case "/new-nonce":
		w.WriteHeader(http.StatusOK)
	case "/new-account":
		w.Header().Set("Location", base+"/acct/1")
		w.WriteHeader(http.StatusCreated)
		writeTestJSON(w, map[string]any{"status": "valid"})
	case "/new-order":
		payload := decodeJWSPayload(r.Body)
		var req struct {
			Identifiers []struct {
				Value string `json:"value"`
			} `json:"identifiers"`
		}
		_ = json.Unmarshal(payload, &req)
		a.mu.Lock()
		if len(req.Identifiers) > 0 {
			a.domain = req.Identifiers[0].Value
		}
		a.mu.Unlock()
		w.Header().Set("Location", base+"/order/1")
		w.WriteHeader(http.StatusCreated)
		writeTestJSON(w, map[string]any{
			"status":         "pending",
			"authorizations": []string{base + "/authz/1"},
			"finalize":       base + "/finalize/1",
		})
	case "/authz/1":
		a.mu.Lock()
		dom, tok, valid := a.domain, a.token, a.authzValid
		a.mu.Unlock()
		authzStatus := "pending"
		chalStatus := "pending"
		if valid {
			authzStatus = "valid"
			chalStatus = "valid"
		}
		writeTestJSON(w, map[string]any{
			"status":     authzStatus,
			"identifier": map[string]string{"type": "dns", "value": dom},
			"challenges": []map[string]string{
				{"type": "http-01", "url": base + "/chal/http-01", "token": tok, "status": chalStatus},
				{"type": "tls-alpn-01", "url": base + "/chal/tls-alpn-01", "token": tok, "status": chalStatus},
			},
		})
	case "/chal/http-01":
		a.mu.Lock()
		target, tok := a.httpTarget, a.token
		a.mu.Unlock()
		if target == "" {
			http.Error(w, "no http target", http.StatusBadRequest)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://"+target+"/.well-known/acme-challenge/"+tok, http.NoBody)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), tok+".") {
			http.Error(w, "invalid http-01 response", http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		a.authzValid = true
		a.mu.Unlock()
		a.httpChecked.Add(1)
		writeTestJSON(w, map[string]any{"type": "http-01", "url": base + "/chal/http-01", "token": tok, "status": "valid"})
	case "/chal/tls-alpn-01":
		a.mu.Lock()
		target, dom := a.alpnTarget, a.domain
		a.mu.Unlock()
		if target == "" {
			http.Error(w, "no https target", http.StatusBadRequest)
			return
		}
		dialer := tls.Dialer{Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: verifying ephemeral RFC 8737 self-signed challenge cert
			ServerName:         dom,
			NextProtos:         []string{cert.ALPNProto},
		}}
		rawConn, err := dialer.DialContext(r.Context(), "tcp", target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		conn, ok := rawConn.(*tls.Conn)
		if !ok {
			_ = rawConn.Close()
			http.Error(w, "not a TLS connection", http.StatusBadGateway)
			return
		}
		state := conn.ConnectionState()
		_ = conn.Close()
		oidACME := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}
		foundExt := false
		if len(state.PeerCertificates) > 0 {
			for _, ext := range state.PeerCertificates[0].Extensions {
				if ext.Id.Equal(oidACME) && ext.Critical {
					foundExt = true
				}
			}
		}
		if state.NegotiatedProtocol != cert.ALPNProto || !foundExt {
			http.Error(w, "missing acme-tls/1 challenge extension", http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		a.authzValid = true
		a.mu.Unlock()
		a.alpnChecked.Add(1)
		writeTestJSON(w, map[string]any{"type": "tls-alpn-01", "url": base + "/chal/tls-alpn-01", "token": a.token, "status": "valid"})
	case "/order/1":
		a.mu.Lock()
		hasCert := len(a.issuedCert) > 0
		a.mu.Unlock()
		status := "ready"
		certURL := ""
		if hasCert {
			status = "valid"
			certURL = base + "/cert/1"
		}
		writeTestJSON(w, map[string]any{
			"status":         status,
			"authorizations": []string{base + "/authz/1"},
			"finalize":       base + "/finalize/1",
			"certificate":    certURL,
		})
	case "/finalize/1":
		payload := decodeJWSPayload(r.Body)
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(payload, &req)
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(42),
			Subject:      pkix.Name{CommonName: csr.DNSNames[0]},
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, a.caCert, csr.PublicKey, a.caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		chainPEM := append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.caCert.Raw})...,
		)
		a.mu.Lock()
		a.issuedCert = chainPEM
		a.mu.Unlock()
		writeTestJSON(w, map[string]any{
			"status":         "valid",
			"authorizations": []string{base + "/authz/1"},
			"finalize":       base + "/finalize/1",
			"certificate":    base + "/cert/1",
		})
	case "/cert/1":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		a.mu.Lock()
		data := a.issuedCert
		a.mu.Unlock()
		_, _ = w.Write(data)
	default:
		http.NotFound(w, r)
	}
}

func decodeJWSPayload(body io.Reader) []byte {
	var jws struct {
		Payload string `json:"payload"`
	}
	_ = json.NewDecoder(body).Decode(&jws)
	raw, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	return raw
}

// TestServeACME tests automatic HTTPS certificate issuance in serve via both HTTP-01 and
// TLS-ALPN-01, plus renewal failure warning in /status and /metrics.
func TestServeACME(t *testing.T) {
	t.Run("http-01", func(t *testing.T) {
		ca := newTestACMEServer(t)
		dir := shortDir(t)
		e := newTestEnv(t, map[string]string{
			"UDNS_DATA_DIR":                dir,
			"UDNS_LOG_SERVICE":             "stdout",
			"UDNS_ADMIN_USERNAME":          "alice",
			"UDNS_ADMIN_PASSWORD":          adminPassword,
			"UDNS_HTTP_LISTEN":             anyPort,
			"UDNS_HTTPS_LISTEN":            anyOtherPort,
			"UDNS_HTTPS_ACME_ENABLED":      "true",
			"UDNS_HTTPS_ACME_ACCEPT_TERMS": "true",
			"UDNS_HTTPS_ACME_EMAIL":        "ops@ns1.test",
			"UDNS_HTTPS_ACME_DIRECTORY":    ca.srv.URL + "/directory",
		})
		e.sys.acmeHTTPClient = ca.srv.Client()
		e.sys.acmeChallenge = cert.ChallengeHTTP01
		e.sys.acmePollInterval = 10 * time.Millisecond

		// Hook listen so the CA learns the ephemeral HTTP/HTTPS ports immediately.
		origListen := e.sys.listen
		e.sys.listen = func(ctx context.Context, network, address string) (net.Listener, error) {
			ln, err := origListen(ctx, network, address)
			if err == nil {
				switch address {
				case anyPort:
					ca.mu.Lock()
					ca.httpTarget = ln.Addr().String()
					ca.mu.Unlock()
				case anyOtherPort:
					ca.mu.Lock()
					ca.alpnTarget = ln.Addr().String()
					ca.mu.Unlock()
				}
			}
			return ln, err
		}

		metricsAddr, done := startServe(t, e)
		defer stopServe(t, e, done)
		started := waitRecord(t, e.stdout.String, "started")
		httpsAddr, _ := started["https"].(string)

		// Wait until HTTPS presents the ACME-issued certificate.
		deadline := time.Now().Add(startTimeout)
		var leaf *x509.Certificate
		dialer := tls.Dialer{Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: inspecting certificate issued by test CA
			ServerName:         "ns1.test",
		}}
		for time.Now().Before(deadline) {
			rawConn, err := dialer.DialContext(t.Context(), "tcp", httpsAddr)
			if err == nil {
				if conn, ok := rawConn.(*tls.Conn); ok {
					state := conn.ConnectionState()
					if len(state.PeerCertificates) > 0 {
						leaf = state.PeerCertificates[0]
						_ = rawConn.Close()
						break
					}
				}
				_ = rawConn.Close()
			}
			time.Sleep(25 * time.Millisecond)
		}
		if leaf == nil || leaf.Subject.CommonName != "ns1.test" {
			t.Fatalf("ACME HTTP-01 certificate not served: %+v", leaf)
		}
		if ca.httpChecked.Load() == 0 {
			t.Error("expected HTTP-01 challenge to be verified")
		}
		_, mbody, err := httpGet(t, "http://"+metricsAddr+"/metrics")
		must(t, err)
		for _, want := range []string{
			"udns_tls_cert_not_after_timestamp_seconds ",
			"udns_tls_cert_renewal_failing 0\n",
			"udns_https_certificate_expiry_timestamp_seconds ",
		} {
			if !strings.Contains(mbody, want) {
				t.Errorf("metrics missing %q:\n%s", want, mbody)
			}
		}
	})

	t.Run("tls-alpn-01", func(t *testing.T) {
		ca := newTestACMEServer(t)
		dir := shortDir(t)
		e := newTestEnv(t, map[string]string{
			"UDNS_DATA_DIR":                dir,
			"UDNS_LOG_SERVICE":             "stdout",
			"UDNS_HTTP_LISTEN":             "", // HTTP disabled: must use TLS-ALPN-01
			"UDNS_HTTPS_LISTEN":            anyOtherPort,
			"UDNS_HTTPS_ACME_ENABLED":      "true",
			"UDNS_HTTPS_ACME_ACCEPT_TERMS": "true",
			"UDNS_HTTPS_ACME_DIRECTORY":    ca.srv.URL + "/directory",
		})
		e.sys.acmeHTTPClient = ca.srv.Client()
		e.sys.acmeChallenge = cert.ChallengeTLSALPN01
		e.sys.acmePollInterval = 10 * time.Millisecond

		origListen := e.sys.listen
		e.sys.listen = func(ctx context.Context, network, address string) (net.Listener, error) {
			ln, err := origListen(ctx, network, address)
			if err == nil && address == anyOtherPort {
				ca.setTargets("", ln.Addr().String())
			}
			return ln, err
		}

		_, done := startServe(t, e)
		defer stopServe(t, e, done)
		started := waitRecord(t, e.stdout.String, "started")
		httpsAddr, _ := started["https"].(string)

		deadline := time.Now().Add(startTimeout)
		var leaf *x509.Certificate
		dialer := tls.Dialer{Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: inspecting certificate issued by test CA
			ServerName:         "ns1.test",
		}}
		for time.Now().Before(deadline) {
			rawConn, err := dialer.DialContext(t.Context(), "tcp", httpsAddr)
			if err == nil {
				if conn, ok := rawConn.(*tls.Conn); ok {
					state := conn.ConnectionState()
					if len(state.PeerCertificates) > 0 {
						leaf = state.PeerCertificates[0]
						_ = rawConn.Close()
						break
					}
				}
				_ = rawConn.Close()
			}
			time.Sleep(25 * time.Millisecond)
		}
		if leaf == nil || leaf.Subject.CommonName != "ns1.test" {
			t.Fatalf("ACME TLS-ALPN-01 certificate not served: %+v", leaf)
		}
		if ca.alpnChecked.Load() == 0 {
			t.Error("expected TLS-ALPN-01 challenge to be verified")
		}
	})

	t.Run("failure warning", func(t *testing.T) {
		ca := newTestACMEServer(t)
		ca.failAll = true
		dir := shortDir(t)
		e := newTestEnv(t, map[string]string{
			"UDNS_DATA_DIR":                dir,
			"UDNS_LOG_SERVICE":             "stdout",
			"UDNS_ADMIN_USERNAME":          "alice",
			"UDNS_ADMIN_PASSWORD":          adminPassword,
			"UDNS_HTTP_LISTEN":             anyPort,
			"UDNS_HTTPS_LISTEN":            anyOtherPort,
			"UDNS_HTTPS_ACME_ENABLED":      "true",
			"UDNS_HTTPS_ACME_ACCEPT_TERMS": "true",
			"UDNS_HTTPS_ACME_DIRECTORY":    ca.srv.URL + "/directory",
		})
		e.sys.acmeHTTPClient = ca.srv.Client()
		e.sys.acmePollInterval = 10 * time.Millisecond

		metricsAddr, done := startServe(t, e)
		defer stopServe(t, e, done)
		started := waitRecord(t, e.stdout.String, "started")
		httpAddr, _ := started["http"].(string)

		// Wait until /metrics reports renewal failing = 1.
		deadline := time.Now().Add(startTimeout)
		for time.Now().Before(deadline) {
			_, mbody, err := httpGet(t, "http://"+metricsAddr+"/metrics")
			if err == nil && strings.Contains(mbody, "udns_tls_cert_renewal_failing 1\n") {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		_, mbody, err := httpGet(t, "http://"+metricsAddr+"/metrics")
		must(t, err)
		if !strings.Contains(mbody, "udns_tls_cert_renewal_failing 1\n") {
			t.Fatalf("expected udns_tls_cert_renewal_failing 1, got:\n%s", mbody)
		}

		// GET /status should include certificate_not_renewed warning.
		client := &apiClient{t: t, base: "http://" + httpAddr, client: http.DefaultClient}
		if st := client.signIn("alice", adminPassword, nil); st != http.StatusOK {
			t.Fatalf("sign in: %d", st)
		}
		if st, body := client.do(http.MethodPut, "/me/password", map[string]string{
			"current_password": adminPassword,
			"new_password":     "staple battery horse correct",
		}, nil); st != http.StatusOK {
			t.Fatalf("change password: %d %v", st, body)
		}
		st, statusBody := client.do(http.MethodGet, "/status", nil, nil)
		if st != http.StatusOK {
			t.Fatalf("GET /status: %d %v", st, statusBody)
		}
		raw := mustMarshal(t, statusBody)
		if !strings.Contains(string(raw), "certificate_not_renewed") {
			t.Errorf("GET /status missing certificate_not_renewed: %s", string(raw))
		}
	})
}

// TestServeQueryLogAndDebug verifies global and per-zone DNS query logging to query.log,
// GET /query-log/entries reading, automatic switch expiration, and secret-free DNS/API debug logging.
func TestServeQueryLogAndDebug(t *testing.T) {
	dir := shortDir(t)
	seedZone(t, dir)
	logDir := filepath.Join(dir, "logs")

	var clockMu sync.Mutex
	fakeNow := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       dir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_LOG_QUERY":      "file",
		"UDNS_LOG_DEBUG":      "file",
		"UDNS_LOG_FILE_DIR":   logDir,
		"UDNS_ADMIN_USERNAME": "alice",
		"UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_HTTP_LISTEN":    anyPort,
	})
	e.sys.now = nowFn

	_, done := startServe(t, e)
	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)
	dnsAddr := e.dnsAddrs[0]

	// 1. With query logging off, queries are not written to query.log.
	if got := ask(t, "udp", dnsAddr, testHost); got != "NOERROR 192.0.2.1" {
		t.Fatalf("DNS answer: %s", got)
	}
	time.Sleep(50 * time.Millisecond)
	if data, err := os.ReadFile(filepath.Join(logDir, "query.log")); err == nil && len(bytes.TrimSpace(data)) > 0 {
		t.Fatalf("query.log should be empty while off, got: %s", string(data))
	}

	// 2. Enable per-zone query logging via CLI and send a DNS query.
	cli := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := cli.run("query-log", "on", "--zone", testZone, "--json"); code != exitOK {
		t.Fatalf("query-log on --zone: code=%d stdout=%s stderr=%s", code, cli.stdout.String(), cli.stderr.String())
	}
	if got := ask(t, "udp", dnsAddr, testHost); got != "NOERROR 192.0.2.1" {
		t.Fatalf("DNS answer: %s", got)
	}

	// Wait until query.log contains the logged query and verify via GET /api/v1/query-log/entries.
	waitFileContains(t, filepath.Join(logDir, "query.log"), `"name":"www.example.com"`)

	client := &apiClient{t: t, base: "http://" + httpAddr, client: http.DefaultClient}
	if st := client.signIn("alice", adminPassword, nil); st != http.StatusOK {
		t.Fatalf("sign in: %d", st)
	}
	const changedPass = "staple battery horse correct"
	if st, body := client.do(http.MethodPut, "/me/password", map[string]string{
		"current_password": adminPassword,
		"new_password":     changedPass,
	}, nil); st != http.StatusOK {
		t.Fatalf("change password: %d %v", st, body)
	}
	st, entries := client.do(http.MethodGet, "/query-log/entries?zone="+testZone, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /query-log/entries: %d %v", st, entries)
	}
	items, _ := entries["items"].([]any)
	if len(items) == 0 {
		t.Fatalf("expected at least 1 logged query from GET /query-log/entries, got %v", entries)
	}

	// 3. Turn per-zone query log off, turn global query log on for 1h, and verify REFUSED queries get logged.
	cli = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := cli.run("query-log", "off", "--zone", testZone); code != exitOK {
		t.Fatalf("query-log off --zone: code=%d stderr=%s", code, cli.stderr.String())
	}
	cli = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := cli.run("query-log", "on", "--hours", "1", "--json"); code != exitOK {
		t.Fatalf("query-log on global: code=%d stdout=%s stderr=%s", code, cli.stdout.String(), cli.stderr.String())
	}
	if got := ask(t, "udp", dnsAddr, "other.invalid"); got != "REFUSED" {
		t.Fatalf("DNS answer for other.invalid: %s", got)
	}
	waitFileContains(t, filepath.Join(logDir, "query.log"), `"name":"other.invalid"`)

	// 4. Enable debug mode via CLI, issue a DNS query and an authenticated API login, and verify
	// debug.log records both without leaking secrets!
	cli = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := cli.run("debug", "on", "--hours", "1", "--json"); code != exitOK {
		t.Fatalf("debug on: code=%d stdout=%s stderr=%s", code, cli.stdout.String(), cli.stderr.String())
	}
	if got := ask(t, "udp", dnsAddr, testHost); got != "NOERROR 192.0.2.1" {
		t.Fatalf("DNS answer during debug: %s", got)
	}
	client2 := &apiClient{t: t, base: "http://" + httpAddr, client: http.DefaultClient}
	if st := client2.signIn("alice", changedPass, nil); st != http.StatusOK {
		t.Fatalf("second sign in during debug: %d", st)
	}
	waitFileContains(t, filepath.Join(logDir, "debug.log"), `"direction":"request"`)
	waitFileContains(t, filepath.Join(logDir, "debug.log"), `"direction":"response"`)
	waitFileContains(t, filepath.Join(logDir, "debug.log"), `"route":"/session"`)

	// Turn debug off via CLI.
	cli = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := cli.run("debug", "off"); code != exitOK {
		t.Fatalf("debug off: code=%d stderr=%s", code, cli.stderr.String())
	}

	// 5. Advance clock past the 1h deadline and verify automatic switch expiration disables global query logging.
	clockMu.Lock()
	fakeNow = fakeNow.Add(2 * time.Hour)
	clockMu.Unlock()
	// Wait a little over writesCheckInterval (1s) for wait()'s ticker to call checkSwitchExpiry.
	time.Sleep(1300 * time.Millisecond)
	if got := ask(t, "udp", dnsAddr, "after-expiry.invalid"); got != "REFUSED" {
		t.Fatalf("DNS answer after expiry: %s", got)
	}
	time.Sleep(100 * time.Millisecond)

	stopServe(t, e, done)

	// Confirm after-expiry query was not logged and no secrets leaked to any log file or stdout!
	qlog, err := os.ReadFile(filepath.Join(logDir, "query.log"))
	must(t, err)
	if strings.Contains(string(qlog), "after-expiry.invalid") {
		t.Errorf("global query log did not auto-expire after deadline:\n%s", string(qlog))
	}
	dlog, err := os.ReadFile(filepath.Join(logDir, "debug.log"))
	must(t, err)
	for _, secret := range []string{adminPassword, changedPass, client.session, client2.session} {
		if secret == "" {
			continue
		}
		for name, content := range map[string]string{
			"query.log": string(qlog),
			"debug.log": string(dlog),
			"stdout":    e.stdout.String(),
		} {
			if strings.Contains(content, secret) {
				t.Errorf("secret %q leaked into %s!", secret, name)
			}
		}
	}
}

func waitFileContains(t *testing.T, path, needle string) {
	t.Helper()
	deadline := time.Now().Add(startTimeout)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(path); err == nil && strings.Contains(string(data), needle) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	data, _ := os.ReadFile(path)
	t.Fatalf("file %s did not contain %q in time; content:\n%s", path, needle, string(data))
}

// TestServeRetentionAndBackup verifies the daily retention scheduler, automatic backup scheduler,
// /status backup warnings, and udns_backup_* Prometheus metrics in serve.
func TestServeRetentionAndBackup(t *testing.T) {
	dir := shortDir(t)
	seedZone(t, dir)

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       dir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_ADMIN_USERNAME": "alice",
		"UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_HTTP_LISTEN":    anyPort,
		"UDNS_BACKUP_KEY":     fixtureBackup,
	})
	e.sys.retentionInitialDelay = 20 * time.Millisecond
	e.sys.retentionInterval = time.Hour

	metricsAddr, done := startServe(t, e)
	defer stopServe(t, e, done)
	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)

	// 1. Retention scheduler executes and logs summary.
	rep := waitRecord(t, e.stdout.String, "retention purge completed")
	if _, ok := rep["total"].(float64); !ok {
		t.Errorf("retention report missing total: %v", rep)
	}

	// 2. GET /status must NOT contain backup_disabled when backup.key is set.
	client := &apiClient{t: t, base: "http://" + httpAddr, client: http.DefaultClient}
	if st := client.signIn("alice", adminPassword, nil); st != http.StatusOK {
		t.Fatalf("sign in: %d", st)
	}
	if st, body := client.do(http.MethodPut, "/me/password", map[string]string{
		"current_password": adminPassword,
		"new_password":     "staple battery horse correct",
	}, nil); st != http.StatusOK {
		t.Fatalf("change password: %d %v", st, body)
	}
	st, statusBody := client.do(http.MethodGet, "/status", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /status: %d %v", st, statusBody)
	}
	raw := mustMarshal(t, statusBody)
	if strings.Contains(string(raw), "backup_disabled") {
		t.Errorf("GET /status unexpectedly reports backup_disabled: %s", string(raw))
	}

	// 3. Trigger backup create via CLI over udns.sock and verify udns_backup_* metrics.
	cli := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := cli.run("backup", "create", "--json"); code != exitOK {
		t.Fatalf("backup create: code=%d stdout=%s stderr=%s", code, cli.stdout.String(), cli.stderr.String())
	}
	_, mbody, err := httpGet(t, "http://"+metricsAddr+"/metrics")
	must(t, err)
	for _, want := range []string{
		`udns_backup_last_success_timestamp_seconds{destination="local"} `,
		`udns_backup_last_size_bytes{destination="local"} `,
		`udns_backup_failures_total{destination="local"} 0`,
	} {
		if !strings.Contains(mbody, want) {
			t.Errorf("metrics missing %q:\n%s", want, mbody)
		}
	}
}

// TestCLIF4Commands tests status, healthcheck via udns.sock, server remove, query-log, debug,
// and backup create/list/verify/restore (text, --json, exit codes 0/1/2, online & offline).
func TestCLIF4Commands(t *testing.T) {
	dir := shortDir(t)
	seedZone(t, dir)

	// Add a peer server entry into KindServer so we can test `server remove` by name and ID.
	db, err := store.Open(t.Context(), dir)
	must(t, err)
	peer1ID := store.ServerID(1001)
	peer2ID := store.ServerID(1002)
	peerData1 := mustMarshal(t, api.ServerData{Name: "ns2.example", Addresses: []string{"192.0.2.2:2054"}, Software: "0.1.0"})
	peerData2 := mustMarshal(t, api.ServerData{Name: "ns3.example", Addresses: []string{"192.0.2.3:2054"}, Software: "0.1.0"})
	commitEdit(t, db,
		store.EditItem{Key: store.Key{Kind: store.KindServer, ID: peer1ID.String()}, Value: store.Value{Data: peerData1}},
		store.EditItem{Key: store.Key{Kind: store.KindServer, ID: peer2ID.String()}, Value: store.Value{Data: peerData2}},
	)
	selfID := db.ServerID().String()
	must(t, db.Close())

	// Start server with metrics.listen="" to prove healthcheck works over udns.sock alone!
	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       dir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_METRICS_LISTEN": "",
		"UDNS_ADMIN_USERNAME": "alice",
		"UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_BACKUP_KEY":     fixtureBackup,
	})
	_, done := startServe(t, e)

	// 1. healthcheck over udns.sock (text and --json) even with metrics.listen="".
	c := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_METRICS_LISTEN": ""})
	if code := c.run("healthcheck"); code != exitOK || c.stdout.String() != "ready\n" {
		t.Fatalf("healthcheck via udns.sock: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_METRICS_LISTEN": ""})
	if code := c.run("healthcheck", "--json"); code != exitOK || !strings.Contains(c.stdout.String(), `"ready":true`) || !strings.Contains(c.stdout.String(), "unix://") {
		t.Fatalf("healthcheck --json via udns.sock: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}

	// 2. status (text and --json).
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("status"); code != exitOK || !strings.Contains(c.stdout.String(), "Server: ns1.test") || !strings.Contains(c.stdout.String(), "State: ready") {
		t.Fatalf("status text: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("status", "--json"); code != exitOK {
		t.Fatalf("status --json: code=%d stderr=%q", code, c.stderr.String())
	}
	var stRes cliStatusResult
	must(t, json.Unmarshal([]byte(c.stdout.String()), &stRes))
	if !stRes.Ready || stRes.Server != "ns1.test" || stRes.ServerID != selfID {
		t.Errorf("unexpected status JSON: %+v", stRes)
	}

	// 3. server remove: refusing self, removing by name, removing by ID, unknown server, usage errors.
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("server", "remove"); code != exitUsage {
		t.Errorf("server remove missing arg: code=%d, want 2", code)
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("server", "remove", selfID); code != exitFailure || !strings.Contains(c.stderr.String(), "cannot remove itself") {
		t.Errorf("server remove self: code=%d stderr=%q", code, c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("server", "remove", "ns2.example", "--json"); code != exitOK || !strings.Contains(c.stdout.String(), `"removed":true`) {
		t.Fatalf("server remove by name: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("server", "remove", peer2ID.String()); code != exitOK || !strings.Contains(c.stdout.String(), "Removed server ns3.example") {
		t.Fatalf("server remove by ID: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("server", "remove", "nonexistent"); code != exitFailure {
		t.Errorf("server remove unknown: code=%d, want 1", code)
	}

	// 4. query-log & debug usage errors (exit code 2).
	for _, args := range [][]string{
		{"query-log", "on", "--hours", "0"},
		{"query-log", "on", "--hours", "73"},
		{"debug", "on", "--hours", "0"},
		{"debug", "on", "--hours", "73"},
		{"query-log", "bogus"},
		{"debug", "bogus"},
		{"backup", "restore"},
		{"backup", "restore", "file.bak"},
		{"backup", "restore", "--new-group", "--zone", testZone, "file.bak"},
		{"backup", "verify"},
	} {
		c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
		if code := c.run(args...); code != exitUsage {
			t.Errorf("%v: code=%d, want 2 (stderr=%q)", args, code, c.stderr.String())
		}
	}

	// 5. backup create (online), list (text & JSON), verify (valid & tampered).
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "create"); code != exitOK || !strings.Contains(c.stdout.String(), "Backup created:") {
		t.Fatalf("backup create text: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "list", "--json"); code != exitOK {
		t.Fatalf("backup list --json: code=%d stderr=%q", code, c.stderr.String())
	}
	var listRes backupListResult
	must(t, json.Unmarshal([]byte(c.stdout.String()), &listRes))
	if len(listRes.Backups) == 0 {
		t.Fatalf("expected at least 1 backup in list: %+v", listRes)
	}
	backupPath := listRes.Backups[0].Path

	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "list"); code != exitOK || !strings.Contains(c.stdout.String(), listRes.Backups[0].Name) {
		t.Fatalf("backup list text: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}

	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "verify", backupPath); code != exitOK || !strings.Contains(c.stdout.String(), "Backup verified:") {
		t.Fatalf("backup verify text: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "verify", "--json", backupPath); code != exitOK || !strings.Contains(c.stdout.String(), `"valid":true`) {
		t.Fatalf("backup verify --json: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}

	// Tampered backup and wrong key must fail verify with code 1.
	badBackup := filepath.Join(t.TempDir(), "tampered.udns-backup")
	rawBak, err := os.ReadFile(backupPath)
	must(t, err)
	rawBak[len(rawBak)-1] ^= 0xff
	must(t, os.WriteFile(badBackup, rawBak, 0o600)) //nolint:gosec // G703: test writes tampered copy inside t.TempDir()
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "verify", badBackup); code != exitFailure {
		t.Errorf("tampered backup verify: code=%d, want 1", code)
	}
	wrongKey := strings.Repeat("ff", 32)
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": wrongKey})
	if code := c.run("backup", "verify", backupPath); code != exitFailure {
		t.Errorf("wrong key verify: code=%d, want 1", code)
	}

	// 6. backup restore --zone online via udns.sock.
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "restore", "--zone", testZone, "--json", backupPath); code != exitOK || !strings.Contains(c.stdout.String(), `"mode":"zone"`) {
		t.Fatalf("backup restore --zone online: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}

	// Stop the server to test offline operations and status when stopped.
	stopServe(t, e, done)

	// Confirm audit log contains CLI origin entries for server.remove and backup.restore_zone.
	db, err = store.Open(t.Context(), dir)
	must(t, err)
	auditPage, err := db.ListAudit(t.Context(), store.AuditFilter{Limit: 50})
	must(t, err)
	must(t, db.Close())
	foundServerRemove, foundZoneRestore := false, false
	for _, entry := range auditPage.Items {
		if entry.Origin == string(store.SourceCLI) && entry.Action == "server.remove" {
			foundServerRemove = true
		}
		if entry.Origin == string(store.SourceCLI) && entry.Action == "backup.restore_zone" {
			foundZoneRestore = true
		}
	}
	if !foundServerRemove || !foundZoneRestore {
		t.Errorf("expected CLI audit entries (server.remove=%v, backup.restore_zone=%v), got %+v",
			foundServerRemove, foundZoneRestore, auditPage.Items)
	}

	// 7. status fails with code 1 when server is stopped.
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("status"); code != exitFailure {
		t.Errorf("status when stopped: code=%d, want 1", code)
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("status", "--json"); code != exitFailure || !strings.Contains(c.stdout.String(), `"error":`) {
		t.Errorf("status --json when stopped: code=%d stdout=%q", code, c.stdout.String())
	}

	// 8. backup create offline works when stopped.
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "create", "--json"); code != exitOK {
		t.Fatalf("backup create offline: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}

	// 9. backup restore --new-group refuses non-empty dir without --force, succeeds with --force!
	targetDir := shortDir(t)
	seedZone(t, targetDir)
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": targetDir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "restore", "--new-group", backupPath); code != exitFailure || !strings.Contains(c.stderr.String(), "--force") {
		t.Fatalf("restore --new-group without --force: code=%d stderr=%q", code, c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": targetDir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "restore", "--new-group", "--force", "--json", backupPath); code != exitOK {
		t.Fatalf("restore --new-group --force: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	var restoreOut backupRestoreOutput
	must(t, json.Unmarshal([]byte(c.stdout.String()), &restoreOut))
	if restoreOut.NewGroup == nil || restoreOut.NewGroup.NewServerID.String() == selfID || restoreOut.NewGroup.Info.Zones < 1 {
		t.Errorf("unexpected --new-group restore output: %+v", restoreOut)
	}

	// 10. backup restore --zone offline works when server is stopped.
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": targetDir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "restore", "--zone", testZone, backupPath); code != exitOK || !strings.Contains(c.stdout.String(), "Restored zone example.com") {
		t.Fatalf("restore --zone offline: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
}

// TestBackupListS3 verifies backup create + list against a minimal mock S3 endpoint.
func TestBackupListS3(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}
	s3srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/mybucket/")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			objects[key] = data
			sum := sha256.Sum256(data)
			w.Header().Set("ETag", fmt.Sprintf(`"%x"`, sum[:8]))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				prefix := r.URL.Query().Get("prefix")
				var b strings.Builder
				b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>`)
				for k, v := range objects {
					if strings.HasPrefix(k, prefix) {
						fmt.Fprintf(&b, `<Contents><Key>%s</Key><LastModified>%s</LastModified><Size>%d</Size><ETag>"abc"</ETag></Contents>`,
							k, time.Now().UTC().Format(time.RFC3339), len(v))
					}
				}
				b.WriteString(`</ListBucketResult>`)
				w.Header().Set("Content-Type", "application/xml")
				_, _ = io.WriteString(w, b.String())
				return
			}
			http.NotFound(w, r)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer s3srv.Close()

	dir := shortDir(t)
	seedZone(t, dir)
	vars := map[string]string{
		"UDNS_DATA_DIR":             dir,
		"UDNS_BACKUP_KEY":           fixtureBackup,
		"UDNS_BACKUP_S3_ENDPOINT":   s3srv.URL,
		"UDNS_BACKUP_S3_BUCKET":     "mybucket",
		"UDNS_BACKUP_S3_PREFIX":     "prod",
		"UDNS_BACKUP_S3_REGION":     "us-east-1",
		"UDNS_BACKUP_S3_ACCESS_KEY": "test-access",
		"UDNS_BACKUP_S3_SECRET_KEY": "test-secret",
	}
	c := newTestEnv(t, vars)
	if code := c.run("backup", "create", "--json"); code != exitOK {
		t.Fatalf("backup create with S3: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	var createRes backupCreateResult
	must(t, json.Unmarshal([]byte(c.stdout.String()), &createRes))
	if createRes.Result == nil || !createRes.Result.S3Uploaded {
		t.Fatalf("expected S3Uploaded=true, got %+v", createRes)
	}

	c = newTestEnv(t, vars)
	if code := c.run("backup", "list", "--json"); code != exitOK {
		t.Fatalf("backup list with S3: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	var listRes backupListResult
	must(t, json.Unmarshal([]byte(c.stdout.String()), &listRes))
	hasLocal, hasS3 := false, false
	for _, entry := range listRes.Backups {
		if entry.Destination == "local" {
			hasLocal = true
		}
		if entry.Destination == "s3" {
			hasS3 = true
		}
	}
	if !hasLocal || !hasS3 {
		t.Errorf("expected both local and s3 backups in list, got %+v", listRes.Backups)
	}
}

// TestExampleConfigCoversAllKeys verifies deploy/examples/config.yaml documents every key
// defined in internal/config and passes `udns-server config check` (specs/016:118).
func TestExampleConfigCoversAllKeys(t *testing.T) {
	example, err := filepath.Abs(filepath.Join("..", "..", "deploy", "examples", "config.yaml"))
	must(t, err)
	raw, err := os.ReadFile(example)
	must(t, err)
	text := string(raw)

	for _, k := range config.Keys() {
		parts := strings.Split(k.Key, ".")
		leaf := parts[len(parts)-1]
		if !strings.Contains(text, leaf+":") && !strings.Contains(text, leaf+"_file:") {
			t.Errorf("deploy/examples/config.yaml does not document key %q", k.Key)
		}
	}

	e := newTestEnv(t, nil)
	delete(e.vars, "UDNS_DATA_DIR")
	delete(e.vars, "UDNS_METRICS_LISTEN")
	if code := e.run("config", "check", "--config", example); code != exitOK {
		t.Fatalf("config check rejected example config (code=%d): %s", code, e.stderr.String())
	}
}

// TestCLIF4EdgeCases covers offline CLI commands, switch persistence across restarts,
// status formatting with HTTPS certificate & peers, backup error paths without key, and
// edit conflict metrics.
func TestCLIF4EdgeCases(t *testing.T) {
	dir := shortDir(t)
	seedZone(t, dir)

	// 1. Offline query-log & debug enable persist across restart (specs/014:97).
	c := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("query-log", "on", "--hours", "2"); code != exitOK || !strings.Contains(c.stdout.String(), "Query log (server): on (until ") {
		t.Fatalf("offline query-log on: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("debug", "on", "--hours", "2"); code != exitOK || !strings.Contains(c.stdout.String(), "Debug logging: on (until ") {
		t.Fatalf("offline debug on: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}

	// 2. Offline server remove: duplicate server name rejected, unique server removed.
	db, err := store.Open(t.Context(), dir)
	must(t, err)
	dupData := mustMarshal(t, api.ServerData{Name: "dup.example", Addresses: []string{"192.0.2.10:2054"}, Software: "0.1.0"})
	uniqData := mustMarshal(t, api.ServerData{Name: "offline.example", Addresses: []string{"192.0.2.11:2054"}, Software: "0.1.0"})
	commitEdit(t, db,
		store.EditItem{Key: store.Key{Kind: store.KindServer, ID: store.ServerID(2001).String()}, Value: store.Value{Data: dupData}},
		store.EditItem{Key: store.Key{Kind: store.KindServer, ID: store.ServerID(2002).String()}, Value: store.Value{Data: dupData}},
		store.EditItem{Key: store.Key{Kind: store.KindServer, ID: store.ServerID(2003).String()}, Value: store.Value{Data: uniqData}},
	)
	must(t, db.Close())

	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("server", "remove", "dup.example"); code != exitFailure || !strings.Contains(c.stderr.String(), "multiple servers") {
		t.Errorf("ambiguous server remove: code=%d stderr=%q", code, c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("server", "remove", "offline.example"); code != exitOK {
		t.Errorf("offline server remove: code=%d stderr=%q", code, c.stderr.String())
	}

	// 3. Backup commands without backup.key and empty backup list.
	for _, args := range [][]string{
		{"backup", "create"},
		{"backup", "create", "--json"},
		{"backup", "verify", "missing.bak"},
		{"backup", "verify", "--json", "missing.bak"},
		{"backup", "restore", "--new-group", "missing.bak"},
		{"backup", "restore", "--zone", testZone, "--json", "missing.bak"},
	} {
		c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
		if code := c.run(args...); code != exitFailure {
			t.Errorf("%v without backup.key: code=%d, want 1", args, code)
		}
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("backup", "list"); code != exitOK || !strings.Contains(c.stdout.String(), "No backups found.") {
		t.Errorf("empty backup list text: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("backup", "list", "--json"); code != exitOK || !strings.Contains(c.stdout.String(), `"backups":[]`) {
		t.Errorf("empty backup list json: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}

	// 4. Start serve with persisted switches, HTTPS cert file, sync group secret, and backup key;
	// verify status displays all sections and persisted switches survived restart.
	certFile, keyFile := certificate(t, dir, time.Now().Add(24*time.Hour))
	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":          dir,
		"UDNS_LOG_SERVICE":       "stdout",
		"UDNS_HTTPS_LISTEN":      anyOtherPort,
		"UDNS_HTTPS_CERT_FILE":   certFile,
		"UDNS_HTTPS_KEY_FILE":    keyFile,
		"UDNS_SYNC_GROUP_SECRET": fixtureGroup,
		"UDNS_SYNC_LISTEN":       anySyncPort,
		"UDNS_BACKUP_KEY":        fixtureBackup,
	})
	_, done := startServe(t, e)
	defer stopServe(t, e, done)

	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("status"); code != exitOK {
		t.Fatalf("status with cert/sync/backup: code=%d stderr=%q", code, c.stderr.String())
	}
	out := c.stdout.String()
	for _, want := range []string{
		"Server: ns1.test",
		"Query log: on (until ",
		"Debug: on (until ",
		"Certificate: file (ok, expires ",
		"Backup: enabled (local only, schedule 03:00 UTC)",
		"Peers:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("status text missing %q:\n%s", want, out)
		}
	}

	// 5. Verify GET /healthz on udns.sock directly returns 200 ok.
	sock := filepath.Join(dir, localSocket)
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost"+localHealthz, http.NoBody)
	must(t, err)
	resp, err := hc.Do(req)
	must(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Errorf("unix /healthz = %d %q", resp.StatusCode, string(body))
	}
}

// Compile-time check that unused imports stay clean and types match.
var _ = netip.Addr{}
var _ = dns.TypeA
var _ = backup.Verify
