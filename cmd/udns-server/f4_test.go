package main

import (
	"bufio"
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
	"errors"
	"fmt"
	"io"
	"maps"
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
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/backup"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/mcp"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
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

	// 4. After SIGHUP reload, trusted proxy works on /mcp and raw non-normalized paths (/./mcp, /x/../mcp, /mcp/)
	// route to MCP (returning 404 not_found JSON) rather than falling through to the web UI HTML
	// (kills path.Clean removal in siteHandler and enforces exact /mcp per specs/012).
	st, resp := callMCP("/mcp", "Bearer "+token, "", proxied, initReq)
	if st != http.StatusOK {
		t.Fatalf("MCP initialize after SIGHUP: status=%d resp=%v", st, resp)
	}
	result, _ := resp["result"].(map[string]any)
	if result["protocolVersion"] != mcp.ProtocolVersion {
		t.Errorf("protocolVersion = %v, want %s", result["protocolVersion"], mcp.ProtocolVersion)
	}

	callRawMCP := func(rawPath string, payload any) (int, string, map[string]any) {
		t.Helper()
		rawBody, err := json.Marshal(payload)
		must(t, err)
		var dialer net.Dialer
		conn, err := dialer.DialContext(t.Context(), "tcp", httpAddr)
		must(t, err)
		defer func() { _ = conn.Close() }()
		must(t, conn.SetDeadline(time.Now().Add(startTimeout)))
		rawReq := fmt.Sprintf(
			"POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nAuthorization: Bearer %s\r\nX-Forwarded-For: 198.51.100.25\r\nX-Forwarded-Proto: https\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
			rawPath, token, len(rawBody),
		)
		_, err = conn.Write(append([]byte(rawReq), rawBody...))
		must(t, err)
		httpResp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		must(t, err)
		defer func() { _ = httpResp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(httpResp.Body).Decode(&out)
		return httpResp.StatusCode, httpResp.Header.Get("Content-Type"), out
	}
	for _, rawPath := range []string{"/./mcp", "/x/../mcp", "/mcp/", "/mcp/extra", "//mcp"} {
		rawStatus, rawCT, rawOut := callRawMCP(rawPath, initReq)
		if rawStatus != http.StatusNotFound || rawCT != "application/problem+json" || rawOut["code"] != "not_found" {
			t.Fatalf("raw MCP path %q: status=%d ct=%q resp=%v (want 404 application/problem+json not_found)",
				rawPath, rawStatus, rawCT, rawOut)
		}
	}

	// 5. Call create_zone and apply_changes over /mcp, then restore via POST /api/v1/zones/{zone}/restore
	// with a Bearer token so trackedDatabase.Restore increments udns_edits_total{source="api"}.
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
	st, resp = callMCP("/mcp", "Bearer "+token, "", proxied, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "apply_changes",
			"arguments": map[string]any{
				"zone": "mcp.example",
				"changes": []map[string]any{{
					"op":      "put",
					"name":    "app",
					"type":    "A",
					"version": nil,
					"ttl":     300,
					"records": []string{"192.0.2.55"},
				}},
			},
		},
	})
	if st != http.StatusOK {
		t.Fatalf("MCP apply_changes: status=%d resp=%v", st, resp)
	}

	// Fetch latest history batch and restore it via HTTP API using Bearer token (source="api").
	st, histResp := client.do(http.MethodGet, "/zones/mcp.example/history", nil, proxied)
	if st != http.StatusOK {
		t.Fatalf("GET /zones/mcp.example/history: %d %v", st, histResp)
	}
	histItems, _ := histResp["items"].([]any)
	if len(histItems) < 2 {
		t.Fatalf("expected at least 2 history batches, got %v", histResp)
	}
	latestBatch, _ := histItems[0].(map[string]any)
	latestID, _ := latestBatch["id"].(string)
	prevBatch, _ := histItems[1].(map[string]any)
	prevID, _ := prevBatch["id"].(string)
	if latestID == "" || prevID == "" {
		t.Fatalf("missing batch IDs in history: %v", histResp)
	}

	doTokenAPI := func(method, apiPath string, ifMatch string, payload any) (int, map[string]any) {
		t.Helper()
		rawBody, err := json.Marshal(payload)
		must(t, err)
		req, err := http.NewRequestWithContext(t.Context(), method, base+"/api/v1"+apiPath, bytes.NewReader(rawBody))
		must(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Forwarded-For", "198.51.100.25")
		req.Header.Set("X-Forwarded-Proto", "https")
		if ifMatch != "" {
			req.Header.Set("If-Match", `"`+ifMatch+`"`)
		}
		httpResp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer func() { _ = httpResp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(httpResp.Body).Decode(&out)
		return httpResp.StatusCode, out
	}

	// Stale If-Match triggers a conflict in trackedDatabase.Restore -> increments udns_conflicts_total.
	if st, body := doTokenAPI(http.MethodPost, "/zones/mcp.example/restore", prevID, map[string]any{
		"scope": "batch",
		"batch": latestID,
		"value": "before",
	}); st != http.StatusPreconditionFailed {
		t.Fatalf("stale restore: status=%d body=%v, want 412", st, body)
	}
	// Current If-Match succeeds in trackedDatabase.Restore -> increments udns_edits_total{source="api"}.
	if st, body := doTokenAPI(http.MethodPost, "/zones/mcp.example/restore", latestID, map[string]any{
		"scope": "batch",
		"batch": latestID,
		"value": "before",
	}); st != http.StatusOK {
		t.Fatalf("POST /zones/mcp.example/restore: status=%d body=%v", st, body)
	}

	// 6. Verify /metrics exposes F4 edit metrics (including source="mcp", source="api", conflicts, inactive_rrsets).
	_, mbody, err := httpGet(t, "http://"+metricsAddr+"/metrics")
	must(t, err)
	for _, want := range []string{
		`udns_edits_total{source="mcp"} 2`,
		`udns_edits_total{source="api"} 1`,
		`udns_edits_total{source="web"} `,
		`udns_conflicts_total 1`,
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
	waitDebugRecord(t, filepath.Join(logDir, "debug.log"), "dns", "request")
	waitDebugRecord(t, filepath.Join(logDir, "debug.log"), "dns", "response")
	waitDebugRecord(t, filepath.Join(logDir, "debug.log"), "api", "request")
	waitDebugRecord(t, filepath.Join(logDir, "debug.log"), "api", "response")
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
	waitFor(t, startTimeout, "global query log auto-expiry", func() bool {
		st, ql := client.do(http.MethodGet, "/query-log", nil, nil)
		if st != http.StatusOK {
			return false
		}
		enabled, _ := ql["enabled"].(bool)
		return !enabled
	})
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

// waitDebugRecord waits until path contains a JSON log line whose "protocol" and "direction"
// fields match the requested values (killing OnDebug: nil mutations where only API records exist).
func waitDebugRecord(t *testing.T, path, protocol, direction string) {
	t.Helper()
	deadline := time.Now().Add(startTimeout)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(path); err == nil {
			for line := range strings.SplitSeq(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				var rec map[string]any
				if err := json.Unmarshal([]byte(line), &rec); err == nil &&
					rec["protocol"] == protocol && rec["direction"] == direction {
					return
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	data, _ := os.ReadFile(path)
	t.Fatalf("file %s did not contain protocol=%q direction=%q in time; content:\n%s",
		path, protocol, direction, string(data))
}

// TestServeAPISwitchesLive verifies that PUT /api/v1/query-log and PUT /api/v1/debug update the
// live DNS Responder in real time without going through udns.sock (kills OnSwitchChange: nil).
func TestServeAPISwitchesLive(t *testing.T) {
	dir := shortDir(t)
	seedZone(t, dir)
	logDir := filepath.Join(dir, "logs")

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
	_, done := startServe(t, e)
	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)
	dnsAddr := e.dnsAddrs[0]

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

	// 1. Toggle global query_log ON via PUT /api/v1/query-log and verify DNS queries are logged.
	st, qlState := client.do(http.MethodGet, "/query-log", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /query-log: %d %v", st, qlState)
	}
	qlVer, _ := qlState["version"].(string)
	st, qlOn := client.do(http.MethodPut, "/query-log", map[string]any{"enabled": true, "hours": 1}, map[string]string{"If-Match": `"` + qlVer + `"`})
	if st != http.StatusOK {
		t.Fatalf("PUT /query-log on: %d %v", st, qlOn)
	}
	if got := ask(t, "udp", dnsAddr, "api-ql-on.invalid"); got != "REFUSED" {
		t.Fatalf("DNS answer with API query_log on: %s", got)
	}
	waitFileContains(t, filepath.Join(logDir, "query.log"), `"name":"api-ql-on.invalid"`)

	// 2. Toggle global query_log OFF via PUT /api/v1/query-log and verify subsequent DNS queries are NOT logged.
	qlVer, _ = qlOn["version"].(string)
	st, qlOff := client.do(http.MethodPut, "/query-log", map[string]any{"enabled": false, "hours": nil}, map[string]string{"If-Match": `"` + qlVer + `"`})
	if st != http.StatusOK {
		t.Fatalf("PUT /query-log off: %d %v", st, qlOff)
	}
	if got := ask(t, "udp", dnsAddr, "api-ql-off.invalid"); got != "REFUSED" {
		t.Fatalf("DNS answer with API query_log off: %s", got)
	}

	// 3. Toggle debug mode ON via PUT /api/v1/debug and verify DNS request/response debug records appear.
	st, dbgState := client.do(http.MethodGet, "/debug", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /debug: %d %v", st, dbgState)
	}
	dbgVer, _ := dbgState["version"].(string)
	st, dbgOn := client.do(http.MethodPut, "/debug", map[string]any{"enabled": true, "hours": 1}, map[string]string{"If-Match": `"` + dbgVer + `"`})
	if st != http.StatusOK {
		t.Fatalf("PUT /debug on: %d %v", st, dbgOn)
	}
	if got := ask(t, "udp", dnsAddr, testHost); got != "NOERROR 192.0.2.1" {
		t.Fatalf("DNS answer with API debug on: %s", got)
	}
	waitDebugRecord(t, filepath.Join(logDir, "debug.log"), "dns", "request")
	waitDebugRecord(t, filepath.Join(logDir, "debug.log"), "dns", "response")

	// 4. Toggle debug mode OFF via PUT /api/v1/debug and verify subsequent DNS queries are NOT debug-logged.
	dbgVer, _ = dbgOn["version"].(string)
	st, dbgOff := client.do(http.MethodPut, "/debug", map[string]any{"enabled": false, "hours": nil}, map[string]string{"If-Match": `"` + dbgVer + `"`})
	if st != http.StatusOK {
		t.Fatalf("PUT /debug off: %d %v", st, dbgOff)
	}
	if got := ask(t, "udp", dnsAddr, "api-dbg-off.invalid"); got != "REFUSED" {
		t.Fatalf("DNS answer with API debug off: %s", got)
	}

	stopServe(t, e, done)

	qlog, err := os.ReadFile(filepath.Join(logDir, "query.log"))
	must(t, err)
	if strings.Contains(string(qlog), "api-ql-off.invalid") {
		t.Errorf("query.log recorded query after PUT /api/v1/query-log off:\n%s", string(qlog))
	}
	dlog, err := os.ReadFile(filepath.Join(logDir, "debug.log"))
	must(t, err)
	if strings.Contains(string(dlog), "api-dbg-off.invalid") {
		t.Errorf("debug.log recorded DNS query after PUT /api/v1/debug off:\n%s", string(dlog))
	}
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

	// Confirm audit log contains CLI origin entries for server.remove, backup.create, and backup.restore_zone.
	db, err = store.Open(t.Context(), dir)
	must(t, err)
	auditPage, err := db.ListAudit(t.Context(), store.AuditFilter{Limit: 50})
	must(t, err)
	must(t, db.Close())
	foundServerRemove, foundBackupCreateOnline, foundZoneRestore := false, false, false
	for _, entry := range auditPage.Items {
		if strings.Contains(entry.Detail, fixtureBackup) || strings.Contains(entry.Target, fixtureBackup) {
			t.Errorf("audit_log leaked backup key: %+v", entry)
		}
		if entry.Origin == string(store.SourceCLI) && entry.Action == "server.remove" {
			foundServerRemove = true
		}
		if entry.Origin == string(store.SourceCLI) && entry.Action == "backup.create" && entry.Target != "" {
			foundBackupCreateOnline = true
		}
		if entry.Origin == string(store.SourceCLI) && entry.Action == "backup.restore_zone" {
			foundZoneRestore = true
		}
	}
	if !foundServerRemove || !foundBackupCreateOnline || !foundZoneRestore {
		t.Errorf("expected CLI audit entries (server.remove=%v, backup.create=%v, backup.restore_zone=%v), got %+v",
			foundServerRemove, foundBackupCreateOnline, foundZoneRestore, auditPage.Items)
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

	// 8. backup create offline works when stopped and persists an audit_log entry without secrets.
	c = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir, "UDNS_BACKUP_KEY": fixtureBackup})
	if code := c.run("backup", "create", "--json"); code != exitOK {
		t.Fatalf("backup create offline: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
	db, err = store.Open(t.Context(), dir)
	must(t, err)
	auditPageAfterOffline, err := db.ListAudit(t.Context(), store.AuditFilter{Limit: 50})
	must(t, err)
	must(t, db.Close())
	backupCreateCount := 0
	for _, entry := range auditPageAfterOffline.Items {
		if strings.Contains(entry.Detail, fixtureBackup) || strings.Contains(entry.Target, fixtureBackup) {
			t.Errorf("audit_log leaked backup key after offline backup: %+v", entry)
		}
		if entry.Origin == string(store.SourceCLI) && entry.Action == "backup.create" && entry.Target != "" {
			backupCreateCount++
		}
	}
	if backupCreateCount < 2 {
		t.Errorf("expected at least 2 CLI backup.create audit entries (online + offline), got %d: %+v",
			backupCreateCount, auditPageAfterOffline.Items)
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

// TestServeBackupFailedStatus verifies apiBackupStatus exposes backup_failed in GET /api/v1/status
// when a backup destination fails.
func TestServeBackupFailedStatus(t *testing.T) {
	failingS3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "simulated S3 outage", http.StatusInternalServerError)
	}))
	defer failingS3.Close()

	dir := shortDir(t)
	seedZone(t, dir)
	vars := map[string]string{
		"UDNS_DATA_DIR":             dir,
		"UDNS_LOG_SERVICE":          "stdout",
		"UDNS_ADMIN_USERNAME":       "alice",
		"UDNS_ADMIN_PASSWORD":       adminPassword,
		"UDNS_HTTP_LISTEN":          anyPort,
		"UDNS_BACKUP_KEY":           fixtureBackup,
		"UDNS_BACKUP_S3_ENDPOINT":   failingS3.URL,
		"UDNS_BACKUP_S3_BUCKET":     "mybucket",
		"UDNS_BACKUP_S3_REGION":     "us-east-1",
		"UDNS_BACKUP_S3_ACCESS_KEY": "test-access",
		"UDNS_BACKUP_S3_SECRET_KEY": "test-secret",
	}
	e := newTestEnv(t, vars)
	metricsAddr, done := startServe(t, e)
	defer stopServe(t, e, done)
	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)

	// Trigger backup create over udns.sock; local succeeds, S3 upload fails with 500.
	cli := newTestEnv(t, vars)
	if code := cli.run("backup", "create", "--json"); code != exitOK {
		t.Fatalf("backup create with failing S3: code=%d stdout=%s stderr=%s", code, cli.stdout.String(), cli.stderr.String())
	}

	// GET /api/v1/status must surface backup_failed from apiBackupStatus.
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
	if !strings.Contains(string(raw), `"code":"backup_failed"`) {
		t.Errorf("GET /status missing backup_failed warning: %s", string(raw))
	}

	_, mbody, err := httpGet(t, "http://"+metricsAddr+"/metrics")
	must(t, err)
	if !strings.Contains(mbody, `udns_backup_failures_total{destination="s3"} 1`) {
		t.Errorf("metrics missing s3 backup failure:\n%s", mbody)
	}

	// Unit check: apiBackupStatus with nil scheduler returns Enabled=false.
	var emptySrv server
	if bs := emptySrv.apiBackupStatus(); bs.Enabled || bs.Failing {
		t.Errorf("nil backup status = %+v, want disabled/non-failing", bs)
	}
}

// syncWriteGate pauses outbound writes on accepted sync connections so tests can advance
// the local store while keeping a connected peer behind without closing the TCP connection.
type syncWriteGate struct {
	mu     sync.Mutex
	paused bool
	ch     chan struct{}
}

func (g *syncWriteGate) pause() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.paused {
		g.paused = true
		g.ch = make(chan struct{})
	}
}

func (g *syncWriteGate) resume() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.paused {
		g.paused = false
		close(g.ch)
	}
}

func (g *syncWriteGate) wait(closed <-chan struct{}) error {
	g.mu.Lock()
	paused, ch := g.paused, g.ch
	g.mu.Unlock()
	if !paused {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-closed:
		return net.ErrClosed
	}
}

type gatedListener struct {
	net.Listener
	gate *syncWriteGate
}

func (l *gatedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &gatedConn{Conn: conn, gate: l.gate, closed: make(chan struct{})}, nil
}

type gatedConn struct {
	net.Conn
	gate      *syncWriteGate
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *gatedConn) Write(p []byte) (int, error) {
	if err := c.gate.wait(c.closed); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

func (c *gatedConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestRetentionOptionsAndStop covers retentionOptions delegating directly to s.sync.PeerConfirmed()
// (including connected peers reporting StatePartial, never synthesizing unconfirmed local sequences,
// and excluding disconnected peers), s.sync.PeerMissingPrivate() (ProtectedBatches even when local
// MissingPrivate is empty), and startRetention stopping cleanly.
func TestRetentionOptionsAndStop(t *testing.T) {
	ctx := t.Context()

	st1, err := store.Open(ctx, t.TempDir())
	must(t, err)
	defer func() { _ = st1.Close() }()
	st2, err := store.Open(ctx, t.TempDir())
	must(t, err)
	defer func() { _ = st2.Close() }()
	must(t, st1.MarkFirstCopyDone(ctx))

	// Create a batch with a private part in an isolated third store. Later, once eng1 and eng2
	// are connected and outbound writes from eng1 -> eng2 are paused, we will apply fullBatch
	// (with Private) to st1 and the omitted batch (PrivateOmitted=true) to st2 so that st1 has
	// the secret locally (st1.MissingPrivate is empty) while peer eng2 requests privRes.Version
	// in MissingPrivate.
	st3, err := store.Open(ctx, t.TempDir())
	must(t, err)
	defer func() { _ = st3.Close() }()
	privRes, err := st3.Commit(ctx, store.Edit{
		Author: "test",
		Source: store.SourceCLI,
		Items: []store.EditItem{{
			Key:     store.Key{Kind: store.KindAccount, Account: "missingpriv"},
			Value:   store.Value{Data: []byte(`{"active":true}`)},
			Private: store.Private("secret-account-material"),
		}},
	})
	must(t, err)
	fullBatch, err := st3.BatchWithPrivate(ctx, privRes.Version)
	must(t, err)
	omittedBatch := fullBatch
	omittedBatch.Changes = append([]store.Change(nil), fullBatch.Changes...)
	omittedBatch.Changes[0].Private = nil
	omittedBatch.Changes[0].PrivateOmitted = true

	var lc net.ListenConfig
	rawLn1, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	must(t, err)
	gate := &syncWriteGate{}
	defer gate.resume()
	ln1 := &gatedListener{Listener: rawLn1, gate: gate}

	logger, err := ulog.New(ulog.Options{Server: "ns1.test", Service: []ulog.Destination{ulog.DestStdout}, Stdout: io.Discard})
	must(t, err)
	defer func() { _ = logger.Shutdown(ctx) }()

	// Both eng1 and eng2 include an unreachable peer ("127.0.0.1:1") so eng2 reports StatePartial
	// even after catching up with eng1. eng2 dials eng1 without a listener of its own so every
	// batch eng1 sends to eng2 passes through ln1's write gate.
	eng1, err := usync.New(usync.Options{
		Store:        st1,
		Logger:       logger,
		ServerName:   "ns1.test",
		Software:     "0.1.0",
		Listen:       ln1.Addr().String(),
		Listener:     ln1,
		Peers:        []string{"127.0.0.1:1"},
		NewGroup:     true,
		GroupSecret:  []byte(fixtureGroup),
		PingInterval: 100 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	must(t, err)
	eng2, err := usync.New(usync.Options{
		Store:        st2,
		Logger:       logger,
		ServerName:   "ns2.test",
		Software:     "0.1.0",
		Peers:        []string{ln1.Addr().String(), "127.0.0.1:1"},
		GroupSecret:  []byte(fixtureGroup),
		PingInterval: 100 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	must(t, err)
	must(t, eng1.Start(ctx))
	defer func() { _ = eng1.Stop(context.Background()) }()
	must(t, eng2.Start(ctx))
	defer func() { _ = eng2.Stop(context.Background()) }()

	// Wait until eng2 has caught up on st1 while reporting StatePartial to eng1.
	st1ID := st1.ServerID()
	peer2ID := st2.ServerID()
	waitFor(t, startTimeout, "eng1 peer convergence in StatePartial", func() bool {
		have1, err := st1.Received(ctx)
		if err != nil || have1[st1ID] == 0 {
			return false
		}
		pc := eng1.PeerConfirmed()
		p2Have := pc[peer2ID]
		if p2Have == nil || p2Have[st1ID] < have1[st1ID] {
			return false
		}
		for _, p := range eng1.Peers() {
			if p.ID == peer2ID.String() && p.Connected && p.PendingBatches == 0 && p.State == usync.StatePartial {
				return true
			}
		}
		return false
	})

	cfg := &config.Config{
		Retention: config.Retention{
			History: 90 * 24 * time.Hour,
		},
	}
	s := &server{
		cfg:  cfg,
		db:   &trackedDatabase{database: st1},
		sync: eng1,
	}
	wantConfirmed := eng1.PeerConfirmed()
	opts := s.retentionOptions(ctx)
	if len(opts.PeerConfirmed) != 1 {
		t.Fatalf("retentionOptions PeerConfirmed len = %d, want 1 (partial peer included, unreachable excluded): %+v",
			len(opts.PeerConfirmed), opts.PeerConfirmed)
	}
	if !maps.Equal(opts.PeerConfirmed[peer2ID], wantConfirmed[peer2ID]) {
		t.Fatalf("retentionOptions PeerConfirmed[%s] = %+v, want exact PeerConfirmed() %+v",
			peer2ID, opts.PeerConfirmed[peer2ID], wantConfirmed[peer2ID])
	}
	if len(opts.ProtectedBatches) != 0 {
		t.Errorf("retentionOptions ProtectedBatches before peer missing-private = %+v, want empty", opts.ProtectedBatches)
	}

	// Mutating the returned map must not affect eng1's confirmed state.
	opts.PeerConfirmed[peer2ID][st1ID] = 999999
	if got := s.retentionOptions(ctx).PeerConfirmed[peer2ID][st1ID]; got == 999999 {
		t.Fatalf("mutating retentionOptions PeerConfirmed leaked into sync engine")
	}

	// Pause outbound writes from eng1 -> eng2 and:
	// (a) commit a new local batch on st1: retentionOptions must report seqBefore (never seqAfter);
	// (b) apply fullBatch (with Private) to st1 so local st1.MissingPrivate is EMPTY, and apply
	//     omittedBatch (PrivateOmitted=true) to st2 so peer eng2 requests privRes.Version via
	//     MissingPrivate: retentionOptions must include privRes.Version in ProtectedBatches from
	//     s.sync.PeerMissingPrivate() even though st1.MissingPrivate is empty!
	seqBefore := wantConfirmed[peer2ID][st1ID]
	gate.pause()
	_, err = st1.Apply(ctx, fullBatch)
	must(t, err)
	localMissing, err := st1.MissingPrivate(ctx, store.Version{}, 0)
	must(t, err)
	if len(localMissing) != 0 {
		t.Fatalf("expected local st1.MissingPrivate to be empty, got %+v", localMissing)
	}
	_, err = st2.Apply(ctx, omittedBatch)
	must(t, err)
	_, err = st1.Commit(ctx, store.Edit{
		Author: "test",
		Source: store.SourceCLI,
		Items: []store.EditItem{{
			Key:   store.Key{Kind: store.KindAccount, Account: "unconfirmed-local"},
			Value: store.Value{Data: []byte(`{"active":true}`)},
		}},
	})
	must(t, err)
	have1After, err := st1.Received(ctx)
	must(t, err)
	seqAfter := have1After[st1ID]
	if seqAfter <= seqBefore {
		t.Fatalf("expected local seq to advance: before=%d after=%d", seqBefore, seqAfter)
	}
	waitFor(t, startTimeout, "retentionOptions ProtectedBatches includes peer MissingPrivate", func() bool {
		_, ok := s.retentionOptions(ctx).ProtectedBatches[privRes.Version]
		return ok
	})
	optsAhead := s.retentionOptions(ctx)
	if _, ok := optsAhead.ProtectedBatches[privRes.Version]; !ok {
		t.Fatalf("retentionOptions ProtectedBatches missing peer-requested %s: %+v", privRes.Version, optsAhead.ProtectedBatches)
	}
	if got := optsAhead.PeerConfirmed[peer2ID][st1ID]; got != seqBefore {
		t.Fatalf("retentionOptions synthesized unconfirmed seq: got %d, want confirmed %d (local is %d)",
			got, seqBefore, seqAfter)
	}
	if !maps.Equal(optsAhead.PeerConfirmed[peer2ID], eng1.PeerConfirmed()[peer2ID]) {
		t.Fatalf("retentionOptions PeerConfirmed diverged from eng1.PeerConfirmed(): got %+v want %+v",
			optsAhead.PeerConfirmed[peer2ID], eng1.PeerConfirmed()[peer2ID])
	}
	gate.resume()

	// Once resumed, eng2 confirms seqAfter and receives the private part so ProtectedBatches clears.
	waitFor(t, startTimeout, "eng2 confirms seqAfter and clears MissingPrivate", func() bool {
		o := s.retentionOptions(ctx)
		_, stillProtected := o.ProtectedBatches[privRes.Version]
		return o.PeerConfirmed[peer2ID][st1ID] >= seqAfter && !stillProtected
	})

	// Stopping eng2 marks peer2ID as disconnected; retentionOptions must exclude it from PeerConfirmed.
	must(t, eng2.Stop(ctx))
	waitFor(t, startTimeout, "eng1 peer disconnection", func() bool {
		for _, p := range eng1.Peers() {
			if p.ID == peer2ID.String() && !p.Connected {
				return true
			}
		}
		return false
	})
	optsDisconnected := s.retentionOptions(ctx)
	if len(optsDisconnected.PeerConfirmed) != 0 {
		t.Errorf("retentionOptions PeerConfirmed after peer stop = %+v, want empty (disconnected peer must be excluded)", optsDisconnected.PeerConfirmed)
	}

	// Nil database branch returns configured durations without error.
	nilSrv := &server{cfg: cfg}
	nilOpts := nilSrv.retentionOptions(ctx)
	if nilOpts.History != cfg.Retention.History || nilOpts.PeerConfirmed != nil || nilOpts.ProtectedBatches != nil {
		t.Errorf("nil db retentionOptions = %+v", nilOpts)
	}

	// Verify startRetention is a no-op with nil db and stops cleanly via its listener hook.
	if err := nilSrv.startRetention(ctx); err != nil || len(nilSrv.listeners) != 0 {
		t.Fatalf("startRetention with nil db: err=%v listeners=%d", err, len(nilSrv.listeners))
	}
	stopSrv := &server{
		cfg:    cfg,
		sys:    &system{retentionInterval: time.Hour, retentionInitialDelay: time.Hour},
		db:     &trackedDatabase{database: st1},
		logger: logger,
	}
	must(t, stopSrv.startRetention(ctx))
	if len(stopSrv.listeners) != 1 {
		t.Fatalf("expected 1 retention listener, got %d", len(stopSrv.listeners))
	}
	if err := stopSrv.listeners[0].stop(ctx); err != nil {
		t.Fatalf("normal retention stop failed: %v", err)
	}
}

// TestLocalStatusWaitingAndStaleSocket verifies buildCLIStatus suppresses no_administrator while
// waiting for the first copy, and startLocal removes stale udns.sock files before listenLocal.
func TestLocalStatusWaitingAndStaleSocket(t *testing.T) {
	ctx := t.Context()

	// 1. buildCLIStatus: Waiting=true with 0 admins must NOT emit no_administrator; Waiting=false MUST emit it.
	db, err := store.Open(ctx, t.TempDir())
	must(t, err)
	defer func() { _ = db.Close() }()
	am := auth.New(db, auth.Options{})
	defer am.Close()

	cfg := &config.Config{
		Server: config.Server{Name: "ns-wait.test"},
	}
	s := &server{
		cfg:   cfg,
		sys:   newSystem(io.Discard, io.Discard),
		db:    db,
		auth:  am,
		start: time.Now().UTC(),
	}
	s.health.SetWaiting(true)
	waitingStatus := s.buildCLIStatus(ctx)
	for _, w := range waitingStatus.Warnings {
		if w.Code == "no_administrator" {
			t.Errorf("buildCLIStatus emitted no_administrator while Waiting=true: %+v", waitingStatus.Warnings)
		}
	}

	s.health.SetWaiting(false)
	readyStatus := s.buildCLIStatus(ctx)
	foundNoAdmin := false
	for _, w := range readyStatus.Warnings {
		if w.Code == "no_administrator" {
			foundNoAdmin = true
		}
	}
	if !foundNoAdmin {
		t.Errorf("buildCLIStatus missing no_administrator when Waiting=false and 0 admins: %+v", readyStatus.Warnings)
	}

	// 2. Stale udns.sock is removed in startLocal even when listenLocal fails (long path) and updated warning is logged.
	longDir := filepath.Join(t.TempDir(), strings.Repeat("long", 30))
	must(t, os.Mkdir(longDir, 0o700))
	staleLong := filepath.Join(longDir, localSocket)
	must(t, os.WriteFile(staleLong, []byte("stale"), 0o600))
	out := startOnce(t, map[string]string{
		"UDNS_DATA_DIR":       longDir,
		"UDNS_ADMIN_USERNAME": "alice",
		"UDNS_ADMIN_PASSWORD": adminPassword,
	})
	if _, err := os.Stat(staleLong); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale %s was not removed when listenLocal failed: stat err=%v", staleLong, err)
	}
	if !hasRecord(t, out, "the local socket is off; local CLI commands (status, healthcheck, admin reset-password, server remove, query-log, debug, backup) cannot reach the running server") {
		t.Errorf("expected updated local socket warning in stdout:\n%s", out)
	}

	// 3. Stale udns.sock in a normal data_dir is removed and replaced by a live local socket on startup.
	dir := shortDir(t)
	staleNormal := filepath.Join(dir, localSocket)
	must(t, os.WriteFile(staleNormal, []byte("stale"), 0o600))
	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       dir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_ADMIN_USERNAME": "alice",
		"UDNS_ADMIN_PASSWORD": adminPassword,
	})
	_, done := startServe(t, e)
	defer stopServe(t, e, done)
	c := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := c.run("healthcheck"); code != exitOK || c.stdout.String() != "ready\n" {
		t.Fatalf("healthcheck after stale socket replacement: code=%d stdout=%q stderr=%q", code, c.stdout.String(), c.stderr.String())
	}
}

// TestServeAccessLogFlushOnShutdownAndCLIDebugImmediate verifies that:
//  1. Toggling debug on/off via the local CLI socket invalidates the API debug switch cache immediately
//     (without waiting for the 1s TTL) via onSwitchChange -> API.NotifySwitch.
//  2. SIGTERM drains pending batched access_log entries via API.FlushAccess before closing the database.
func TestServeAccessLogFlushOnShutdownAndCLIDebugImmediate(t *testing.T) {
	dir := shortDir(t)
	seedZone(t, dir)
	logDir := filepath.Join(dir, "logs")

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       dir,
		"UDNS_LOG_SERVICE":    "stdout",
		"UDNS_LOG_DEBUG":      "file",
		"UDNS_LOG_FILE_DIR":   logDir,
		"UDNS_ADMIN_USERNAME": "alice",
		"UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_HTTP_LISTEN":    anyPort,
	})
	_, done := startServe(t, e)
	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)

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

	// 1. Prime the API debug cache with debug=OFF, then immediately toggle debug ON via CLI and issue a request.
	if st, body := client.do(http.MethodGet, "/me", nil, nil); st != http.StatusOK {
		t.Fatalf("GET /me before cli debug on: %d %v", st, body)
	}
	cli := newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := cli.run("debug", "on", "--hours", "1", "--json"); code != exitOK {
		t.Fatalf("cli debug on: code=%d stdout=%s stderr=%s", code, cli.stdout.String(), cli.stderr.String())
	}
	if st, body := client.do(http.MethodPost, "/zones", map[string]any{
		"names":       []string{"cli-dbg-on.example"},
		"nameservers": []string{"ns1.example.net."},
		"contact":     "hostmaster.example.net.",
	}, nil); st != http.StatusCreated {
		t.Fatalf("POST /zones after cli debug on: %d %v", st, body)
	}
	waitFileContains(t, filepath.Join(logDir, "debug.log"), "cli-dbg-on.example")

	// 2. Immediately toggle debug OFF via CLI and issue a distinctive zone creation that MUST NOT be debug-logged.
	cli = newTestEnv(t, map[string]string{"UDNS_DATA_DIR": dir})
	if code := cli.run("debug", "off"); code != exitOK {
		t.Fatalf("cli debug off: code=%d stderr=%s", code, cli.stderr.String())
	}
	if st, body := client.do(http.MethodPost, "/zones", map[string]any{
		"names":       []string{"cli-dbg-off.example"},
		"nameservers": []string{"ns1.example.net."},
		"contact":     "hostmaster.example.net.",
	}, nil); st != http.StatusCreated {
		t.Fatalf("POST /zones after cli debug off: %d %v", st, body)
	}

	// 3. Issue final requests and immediately send SIGTERM (well before the 25ms batch flush timer)
	// without calling GET /access-log; shutdown must flush them before closing the database.
	if st, body := client.do(http.MethodGet, "/status", nil, nil); st != http.StatusOK {
		t.Fatalf("GET /status before shutdown: %d %v", st, body)
	}
	if st, body := client.do(http.MethodGet, "/servers", nil, nil); st != http.StatusOK {
		t.Fatalf("GET /servers before shutdown: %d %v", st, body)
	}
	stopServe(t, e, done)

	// Verify debug.log did not record the post-CLI-off request.
	dlog, err := os.ReadFile(filepath.Join(logDir, "debug.log"))
	must(t, err)
	if strings.Contains(string(dlog), "cli-dbg-off.example") {
		t.Errorf("debug.log recorded API request immediately after CLI debug off:\n%s", string(dlog))
	}

	// Re-open the database offline and verify the last requests before SIGTERM are persisted in access_log.
	db, err := store.Open(t.Context(), dir)
	must(t, err)
	defer func() { _ = db.Close() }()
	page, err := db.ListAccess(t.Context(), store.AccessFilter{Limit: 50})
	must(t, err)
	var sawStatus, sawServers bool
	for _, entry := range page.Items {
		if entry.Route == "/status" && entry.Status == http.StatusOK {
			sawStatus = true
		}
		if entry.Route == "/servers" && entry.Status == http.StatusOK {
			sawServers = true
		}
	}
	if !sawStatus || !sawServers {
		t.Fatalf("pending access_log entries lost on shutdown: sawStatus=%t sawServers=%t items=%+v", sawStatus, sawServers, page.Items)
	}
}

type flakySwitchDB struct {
	database
	mu         sync.Mutex
	getFails   int
	setFails   int
	getCalls   int
	setCalls   int
	lastSetVal bool
}

func (f *flakySwitchDB) GetSwitch(ctx context.Context, name store.SwitchName) (store.SwitchState, error) {
	f.mu.Lock()
	f.getCalls++
	fail := f.getFails > 0
	if fail {
		f.getFails--
	}
	f.mu.Unlock()
	if fail {
		return store.SwitchState{}, errors.New("transient get switch error")
	}
	return f.database.GetSwitch(ctx, name)
}

func (f *flakySwitchDB) SetSwitch(ctx context.Context, name store.SwitchName, expectedVersion uint64, enabled bool, until *time.Time) (store.SwitchState, error) {
	f.mu.Lock()
	f.setCalls++
	f.lastSetVal = enabled
	fail := f.setFails > 0
	if fail {
		f.setFails--
	}
	f.mu.Unlock()
	if fail {
		return store.SwitchState{}, errors.New("transient set switch error")
	}
	return f.database.SetSwitch(ctx, name, expectedVersion, enabled, until)
}

// TestCheckSwitchExpiryTransientDBRetry verifies that checkSwitchExpiry disables responder logging
// immediately, disables apiSrv debug caching via NotifySwitch even on transient DB errors, and
// retries persisting the disabled switch on subsequent ticks until persistence succeeds.
func TestCheckSwitchExpiryTransientDBRetry(t *testing.T) {
	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()

	var debugBuf syncBuffer
	logger, err := ulog.New(ulog.Options{
		Debug:  []ulog.Destination{ulog.DestStdout},
		Stdout: &debugBuf,
	})
	must(t, err)
	defer func() { must(t, logger.Shutdown(context.Background())) }()

	// Persist debug switch as enabled with a near-future deadline.
	baseNow := time.Now().UTC().Truncate(time.Second)
	until := baseNow.Add(time.Minute)
	cur, err := st.GetSwitch(t.Context(), store.SwitchDebug)
	must(t, err)
	enabledState, err := st.SetSwitch(t.Context(), store.SwitchDebug, cur.Version, true, &until)
	must(t, err)

	flaky := &flakySwitchDB{database: st, getFails: 1, setFails: 1}
	currentTime := baseNow.Add(2 * time.Minute)

	apiSrv := api.New(api.Options{Store: flaky, Logger: logger, Server: "ns1", Started: baseNow})
	defer apiSrv.FlushAccess(context.Background())

	resp := dnsserver.NewResponderWithOptions(dnsserver.ResponderOptions{
		Source:       st,
		Logger:       logger,
		DebugEnabled: true,
	})
	s := &server{
		sys:       &system{now: func() time.Time { return currentTime }},
		db:        flaky,
		api:       apiSrv,
		responder: resp,
	}
	// Seed live switch state via onSwitchChange (same path as API/CLI enable).
	s.onSwitchChange(store.SwitchDebug, enabledState)

	apiDebugActive := func(tag string) bool {
		t.Helper()
		before := len(debugBuf.String())
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.test/api/v1/openapi.json", http.NoBody)
		req.RemoteAddr = "127.0.0.1:40000"
		req.TLS = &tls.ConnectionState{}
		w := httptest.NewRecorder()
		apiSrv.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/openapi.json (%s) = %d", tag, w.Code)
		}
		barrier := "debug-barrier-" + tag
		logger.Log(ulog.TypeDebug, ulog.LevelDebug, barrier)
		waitFor(t, startTimeout, "debug logger barrier "+tag, func() bool {
			return strings.Contains(debugBuf.String()[before:], barrier)
		})
		return strings.Contains(debugBuf.String()[before:], `"api request"`)
	}

	if !apiDebugActive("before-tick1") {
		t.Fatal("expected apiSrv debug logging active before Tick 1")
	}

	// Tick 1: GetSwitch fails transiently -> responder & apiSrv disabled, retry retained, DB still has Enabled=true.
	s.checkSwitchExpiry(t.Context())
	s.loggingMu.Lock()
	retry1 := s.debugRetryDisable
	s.loggingMu.Unlock()
	if !retry1 {
		t.Fatal("expected debugRetryDisable=true after transient GetSwitch error")
	}
	if apiDebugActive("after-tick1") {
		t.Fatal("expected apiSrv debug logging disabled after Tick 1 transient GetSwitch error")
	}
	dbState, err := st.GetSwitch(t.Context(), store.SwitchDebug)
	must(t, err)
	if !dbState.Enabled {
		t.Fatal("expected DB switch to still be enabled before retry succeeds")
	}

	// Re-prime apiSrv cache with enabledState to prove Tick 2 itself disables apiSrv when SetSwitch fails.
	apiSrv.NotifySwitch(store.SwitchDebug, enabledState)
	if !apiDebugActive("before-tick2") {
		t.Fatal("expected apiSrv debug logging active after re-priming before Tick 2")
	}

	// Tick 2: GetSwitch succeeds, SetSwitch fails transiently -> retry retained, apiSrv disabled via NotifySwitch.
	s.checkSwitchExpiry(t.Context())
	s.loggingMu.Lock()
	retry2 := s.debugRetryDisable
	s.loggingMu.Unlock()
	if !retry2 {
		t.Fatal("expected debugRetryDisable=true after transient SetSwitch error")
	}
	if apiDebugActive("after-tick2") {
		t.Fatal("expected apiSrv debug logging disabled after Tick 2 transient SetSwitch error")
	}

	// Tick 3: GetSwitch and SetSwitch succeed -> persisted as disabled and retry flag cleared.
	s.checkSwitchExpiry(t.Context())
	s.loggingMu.Lock()
	retry3 := s.debugRetryDisable
	s.loggingMu.Unlock()
	if retry3 {
		t.Fatal("expected debugRetryDisable=false after persistence succeeded")
	}
	if apiDebugActive("after-tick3") {
		t.Fatal("expected apiSrv debug logging disabled after Tick 3")
	}
	dbState, err = st.GetSwitch(t.Context(), store.SwitchDebug)
	must(t, err)
	if dbState.Enabled {
		t.Fatal("expected DB switch to be persisted as disabled after retry")
	}

	// Tick 4: no further DB writes once retry flag is cleared.
	flaky.mu.Lock()
	setCallsAfter := flaky.setCalls
	flaky.mu.Unlock()
	s.checkSwitchExpiry(t.Context())
	flaky.mu.Lock()
	if flaky.setCalls != setCallsAfter {
		t.Fatalf("unexpected SetSwitch call after retry succeeded: %d -> %d", setCallsAfter, flaky.setCalls)
	}
	flaky.mu.Unlock()

	// Verify onSwitchChange clears a pending retry flag if operator re-enables before the next tick.
	s.loggingMu.Lock()
	s.queryLogRetryDisable = true
	s.loggingMu.Unlock()
	newUntil := currentTime.Add(time.Hour)
	s.onSwitchChange(store.SwitchQueryLog, store.SwitchState{Name: store.SwitchQueryLog, Enabled: true, Until: &newUntil})
	s.loggingMu.Lock()
	if s.queryLogRetryDisable {
		t.Fatal("onSwitchChange did not clear queryLogRetryDisable")
	}
	s.loggingMu.Unlock()
}

// TestLocalReadyzWritesStopped verifies that GET /readyz on the local Unix socket matches
// internal/metrics /readyz parity by emitting metrics.BodyWritesStopped as a second line whenever
// WritesStopped is true (both when Ready is true and when Ready is false).
func TestLocalReadyzWritesStopped(t *testing.T) {
	dir := shortDir(t)
	logger, err := ulog.New(ulog.Options{})
	must(t, err)
	defer func() { must(t, logger.Shutdown(context.Background())) }()

	s := &server{
		cfg:    &config.Config{DataDir: dir},
		sys:    newSystem(io.Discard, io.Discard),
		logger: logger,
	}
	must(t, s.startLocal(t.Context()))
	t.Cleanup(func() {
		for _, l := range s.listeners {
			_ = l.stop(context.Background())
		}
	})

	sock := filepath.Join(dir, localSocket)
	client := &http.Client{Transport: &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
	getReadyz := func() (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost"+localReadyz, http.NoBody)
		must(t, err)
		resp, err := client.Do(req)
		must(t, err)
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		must(t, err)
		return resp.StatusCode, string(raw)
	}

	cases := []struct {
		name          string
		ready         bool
		writesStopped bool
		wantStatus    int
		wantBody      string
	}{
		{
			name:       "not ready, writes ok",
			ready:      false,
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   metrics.BodyNotReady + "\n",
		},
		{
			name:       "ready, writes ok",
			ready:      true,
			wantStatus: http.StatusOK,
			wantBody:   metrics.BodyReady + "\n",
		},
		{
			name:          "ready, writes stopped",
			ready:         true,
			writesStopped: true,
			wantStatus:    http.StatusOK,
			wantBody:      metrics.BodyReady + "\n" + metrics.BodyWritesStopped + "\n",
		},
		{
			name:          "not ready, writes stopped",
			ready:         false,
			writesStopped: true,
			wantStatus:    http.StatusServiceUnavailable,
			wantBody:      metrics.BodyNotReady + "\n" + metrics.BodyWritesStopped + "\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s.health.SetReady(tc.ready)
			s.health.SetWritesStopped(tc.writesStopped)
			code, body := getReadyz()
			if code != tc.wantStatus || body != tc.wantBody {
				t.Fatalf("GET %s = (%d, %q), want (%d, %q)", localReadyz, code, body, tc.wantStatus, tc.wantBody)
			}
		})
	}
}

// TestInitLoggingSwitchesExpiredOnStartup verifies that persisted query_log and debug switches
// whose deadline already passed before startup start immediately disabled (false) in the DNS
// responder, while still allowing checkSwitchExpiry to persist enabled=false in SQLite.
func TestInitLoggingSwitchesExpiredOnStartup(t *testing.T) {
	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()

	baseNow := time.Now().UTC().Truncate(time.Second)
	until := baseNow.Add(time.Minute)

	// Persist both switches as enabled with a deadline that has already passed by the time
	// the server starts up (currentTime = baseNow + 2m).
	qlCur, err := st.GetSwitch(t.Context(), store.SwitchQueryLog)
	must(t, err)
	_, err = st.SetSwitch(t.Context(), store.SwitchQueryLog, qlCur.Version, true, &until)
	must(t, err)

	dbgCur, err := st.GetSwitch(t.Context(), store.SwitchDebug)
	must(t, err)
	_, err = st.SetSwitch(t.Context(), store.SwitchDebug, dbgCur.Version, true, &until)
	must(t, err)

	currentTime := baseNow.Add(2 * time.Minute)
	s := &server{
		sys: &system{now: func() time.Time { return currentTime }},
		db:  st,
	}

	// 1. Expired switches start immediately disabled on startup.
	qlEnabled, dbgEnabled := s.initLoggingSwitches(t.Context())
	if qlEnabled || dbgEnabled {
		t.Fatalf("initLoggingSwitches with expired deadlines = (%t, %t), want (false, false)", qlEnabled, dbgEnabled)
	}

	// Responder wired with initLoggingSwitches output must not emit query/debug events before any expiry tick.
	var queryEvents, debugEvents atomic.Int32
	resp := dnsserver.NewResponderWithOptions(dnsserver.ResponderOptions{
		Source:          st,
		Now:             func() time.Time { return currentTime },
		QueryLogEnabled: qlEnabled,
		DebugEnabled:    dbgEnabled,
		OnQueryLog:      func(dnsserver.QueryLogEvent) { queryEvents.Add(1) },
		OnDebug:         func(dnsserver.DebugEvent) { debugEvents.Add(1) },
	})
	s.responder = resp

	var b dns.Builder
	b.Reset(make([]byte, 512), dns.Header{ID: 0x4242})
	name, err := dns.ParseName("example.com.")
	must(t, err)
	must(t, b.AddQuestion(dns.Question{Name: name, Type: dns.TypeA, Class: dns.ClassIN}))
	queryWire, err := b.Finish()
	must(t, err)
	reply, _, ok := resp.RespondDoH(t.Context(), netip.MustParseAddr("198.51.100.5"), 53000, queryWire)
	if !ok || len(reply) == 0 {
		t.Fatalf("RespondDoH = (len=%d, ok=%t), want reply", len(reply), ok)
	}
	if queryEvents.Load() != 0 || debugEvents.Load() != 0 {
		t.Fatalf("responder emitted events for expired startup switches: query=%d debug=%d, want 0 0",
			queryEvents.Load(), debugEvents.Load())
	}

	// 2. checkSwitchExpiry must still persist enabled=false in SQLite for both switches.
	s.checkSwitchExpiry(t.Context())

	qlAfter, err := st.GetSwitch(t.Context(), store.SwitchQueryLog)
	must(t, err)
	if qlAfter.Enabled {
		t.Fatalf("SQLite query_log still enabled after checkSwitchExpiry: %+v", qlAfter)
	}
	dbgAfter, err := st.GetSwitch(t.Context(), store.SwitchDebug)
	must(t, err)
	if dbgAfter.Enabled {
		t.Fatalf("SQLite debug still enabled after checkSwitchExpiry: %+v", dbgAfter)
	}

	// 3. Exact boundary (until == now) also starts disabled, while future (until > now) starts enabled.
	boundary := baseNow.Add(3 * time.Minute)
	_, err = st.SetSwitch(t.Context(), store.SwitchQueryLog, qlAfter.Version, true, &boundary)
	must(t, err)
	future := baseNow.Add(5 * time.Minute)
	_, err = st.SetSwitch(t.Context(), store.SwitchDebug, dbgAfter.Version, true, &future)
	must(t, err)
	currentTime = boundary

	qlEnabled, dbgEnabled = s.initLoggingSwitches(t.Context())
	if qlEnabled {
		t.Fatal("initLoggingSwitches with until == now returned queryLogEnabled=true, want false")
	}
	if !dbgEnabled {
		t.Fatal("initLoggingSwitches with future until returned debugEnabled=false, want true")
	}
}

// TestInitLoggingSwitchesLogsWarningOnError verifies that initLoggingSwitches logs warnings and
// fails closed (false, false) when GetSwitch returns an error at startup.
func TestInitLoggingSwitchesLogsWarningOnError(t *testing.T) {
	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()

	var logBuf syncBuffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.test",
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	must(t, err)

	flaky := &flakySwitchDB{database: st, getFails: 2}
	s := &server{
		sys:    &system{now: time.Now},
		db:     flaky,
		logger: logger,
	}

	qlEnabled, dbgEnabled := s.initLoggingSwitches(t.Context())
	must(t, logger.Shutdown(context.Background()))

	if qlEnabled || dbgEnabled {
		t.Fatalf("initLoggingSwitches on error = (%t, %t), want (false, false)", qlEnabled, dbgEnabled)
	}
	out := logBuf.String()
	for _, want := range []string{
		`"level":"warn"`,
		"could not read query log switch at startup",
		"could not read debug switch at startup",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("startup log missing %q:\n%s", want, out)
		}
	}
}

type failingFirstCopyDB struct {
	database
}

func (f *failingFirstCopyDB) FirstCopyDone() bool { return false }

func (f *failingFirstCopyDB) MarkFirstCopyDone(context.Context) error {
	return errors.New("mark first copy failed")
}

// TestFirstCopyDoneLogsWarningsOnErrors verifies that firstCopyDone logs warnings when persisting
// first copy completion or refreshing TSIG keys fails, and still clears the waiting state.
func TestFirstCopyDoneLogsWarningsOnErrors(t *testing.T) {
	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	// Close store so TSIG key cache refresh fails as well.
	must(t, st.Close())

	var logBuf syncBuffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.test",
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	must(t, err)

	s := &server{
		db:     &failingFirstCopyDB{database: st},
		logger: logger,
	}
	s.health.SetWaiting(true)
	s.tsigKeys.Store(newTSIGKeyLookup(st, nil, &s.health, time.Now, logger))

	s.firstCopyDone()
	must(t, logger.Shutdown(context.Background()))

	if s.health.Waiting() {
		t.Fatal("firstCopyDone did not clear Waiting after errors")
	}
	out := logBuf.String()
	for _, want := range []string{
		"could not persist first copy completion",
		"could not refresh TSIG keys after first copy",
		"the first copy of the data of the group is complete",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("firstCopyDone log missing %q:\n%s", want, out)
		}
	}
}

// TestCheckSwitchExpiryWithoutResponder verifies that checkSwitchExpiry still persists
// enabled=false in SQLite and notifies the API switch cache when no DNS responder is running
// (s.responder == nil).
func TestCheckSwitchExpiryWithoutResponder(t *testing.T) {
	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()

	var debugBuf syncBuffer
	logger, err := ulog.New(ulog.Options{
		Debug:  []ulog.Destination{ulog.DestStdout},
		Stdout: &debugBuf,
	})
	must(t, err)
	defer func() { must(t, logger.Shutdown(context.Background())) }()

	baseNow := time.Now().UTC().Truncate(time.Second)
	until := baseNow.Add(time.Minute)

	qlCur, err := st.GetSwitch(t.Context(), store.SwitchQueryLog)
	must(t, err)
	qlEnabled, err := st.SetSwitch(t.Context(), store.SwitchQueryLog, qlCur.Version, true, &until)
	must(t, err)

	dbgCur, err := st.GetSwitch(t.Context(), store.SwitchDebug)
	must(t, err)
	dbgEnabled, err := st.SetSwitch(t.Context(), store.SwitchDebug, dbgCur.Version, true, &until)
	must(t, err)

	currentTime := baseNow
	apiSrv := api.New(api.Options{Store: st, Logger: logger, Server: "ns1", Started: baseNow})
	defer apiSrv.FlushAccess(context.Background())

	s := &server{
		sys:       &system{now: func() time.Time { return currentTime }},
		db:        st,
		api:       apiSrv,
		responder: nil,
	}
	s.onSwitchChange(store.SwitchQueryLog, qlEnabled)
	s.onSwitchChange(store.SwitchDebug, dbgEnabled)

	apiDebugActive := func(tag string) bool {
		t.Helper()
		before := len(debugBuf.String())
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.test/api/v1/openapi.json", http.NoBody)
		req.RemoteAddr = "127.0.0.1:40000"
		req.TLS = &tls.ConnectionState{}
		w := httptest.NewRecorder()
		apiSrv.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/openapi.json (%s) = %d", tag, w.Code)
		}
		barrier := "no-responder-debug-barrier-" + tag
		logger.Log(ulog.TypeDebug, ulog.LevelDebug, barrier)
		waitFor(t, startTimeout, "debug logger barrier "+tag, func() bool {
			return strings.Contains(debugBuf.String()[before:], barrier)
		})
		return strings.Contains(debugBuf.String()[before:], `"api request"`)
	}

	if !apiDebugActive("before-expiry") {
		t.Fatal("expected apiSrv debug logging active before switch expiry")
	}

	// Advance clock past deadline and run checkSwitchExpiry with s.responder == nil.
	currentTime = baseNow.Add(2 * time.Minute)
	s.checkSwitchExpiry(t.Context())

	qlAfter, err := st.GetSwitch(t.Context(), store.SwitchQueryLog)
	must(t, err)
	if qlAfter.Enabled || qlAfter.Until != nil {
		t.Fatalf("SQLite query_log not persisted disabled without responder: %+v", qlAfter)
	}
	dbgAfter, err := st.GetSwitch(t.Context(), store.SwitchDebug)
	must(t, err)
	if dbgAfter.Enabled || dbgAfter.Until != nil {
		t.Fatalf("SQLite debug not persisted disabled without responder: %+v", dbgAfter)
	}
	if apiDebugActive("after-expiry") {
		t.Fatal("expected apiSrv debug logging disabled after checkSwitchExpiry without responder")
	}
}

// TestMetricsScrapeConcurrentWithOpenDatabase verifies that concurrent GET /metrics scrapes
// running while openDatabase initializes s.db complete without data races, always return
// HTTP 200, and expose udns_edits_total, udns_conflicts_total and udns_inactive_rrsets once
// openDatabase completes (task 075).
func TestMetricsScrapeConcurrentWithOpenDatabase(t *testing.T) {
	e := newTestEnv(t, nil)
	cfg, err := e.sys.load(e.sys.configOptions(""))
	must(t, err)
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.test",
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &syncBuffer{},
	})
	must(t, err)
	defer func() { _ = logger.Shutdown(context.Background()) }()

	e.listenAnywhere()
	s := &server{sys: e.sys, cfg: cfg, logger: logger, start: time.Now()}
	must(t, s.startMetrics(t.Context()))
	defer s.stop(context.Background())

	metricsURL := "http://" + s.metricsAddr + "/metrics"
	transport := &http.Transport{MaxIdleConnsPerHost: 8}
	client := &http.Client{Transport: transport, Timeout: startTimeout}
	defer transport.CloseIdleConnections()

	scrape := func() (int, string, error) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, metricsURL, http.NoBody)
		if err != nil {
			return 0, "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), err
	}

	// Before openDatabase, /metrics already answers 200 and does not emit edit metrics yet.
	code, preBody, err := scrape()
	must(t, err)
	if code != http.StatusOK {
		t.Fatalf("GET /metrics before openDatabase: status=%d, want 200", code)
	}
	if strings.Contains(preBody, "udns_edits_total") {
		t.Errorf("GET /metrics before openDatabase unexpectedly contained udns_edits_total:\n%s", preBody)
	}

	const workers = 4
	var readyWG sync.WaitGroup
	readyWG.Add(workers)
	var workersWG sync.WaitGroup
	stopScrapers := make(chan struct{})
	var errMu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	var opened atomic.Bool
	var postOpenScrapes atomic.Int64
	for range workers {
		workersWG.Go(func() {
			signaled := false
			for {
				status, _, err := scrape()
				if err != nil {
					recordErr(err)
				} else if status != http.StatusOK {
					recordErr(fmt.Errorf("GET /metrics returned status %d, want 200", status))
				}
				if !signaled {
					signaled = true
					readyWG.Done()
				}
				if opened.Load() {
					postOpenScrapes.Add(1)
				}
				select {
				case <-stopScrapers:
					return
				default:
				}
			}
		})
	}

	// Ensure all scraper goroutines are actively hitting /metrics before openDatabase runs.
	readyWG.Wait()
	must(t, s.openDatabase(t.Context()))
	opened.Store(true)
	waitFor(t, startTimeout, "post-openDatabase /metrics scrapes", func() bool {
		return postOpenScrapes.Load() >= workers
	})
	close(stopScrapers)
	workersWG.Wait()

	if firstErr != nil {
		t.Fatalf("concurrent GET /metrics failed: %v", firstErr)
	}

	code, postBody, err := scrape()
	must(t, err)
	if code != http.StatusOK {
		t.Fatalf("GET /metrics after openDatabase: status=%d, want 200", code)
	}
	for _, src := range metrics.EditSources {
		want := `udns_edits_total{source="` + src + `"} 0`
		if !strings.Contains(postBody, want) {
			t.Errorf("GET /metrics after openDatabase missing %q:\n%s", want, postBody)
		}
	}
	for _, want := range []string{
		"udns_conflicts_total 0\n",
		"udns_inactive_rrsets 0\n",
	} {
		if !strings.Contains(postBody, want) {
			t.Errorf("GET /metrics after openDatabase missing %q:\n%s", want, postBody)
		}
	}
}

type slowMaintenanceDB struct {
	database
	purgeStarted  chan struct{}
	purgeCanceled chan struct{}
	switchStarted chan struct{}
	switchCancel  chan struct{}
}

func (d *slowMaintenanceDB) PurgeExpiredRRsets(ctx context.Context, _ time.Time) (int, error) {
	select {
	case d.purgeStarted <- struct{}{}:
	default:
	}
	<-ctx.Done()
	select {
	case d.purgeCanceled <- struct{}{}:
	default:
	}
	return 0, ctx.Err()
}

func (d *slowMaintenanceDB) GetSwitch(ctx context.Context, _ store.SwitchName) (store.SwitchState, error) {
	select {
	case d.switchStarted <- struct{}{}:
	default:
	}
	<-ctx.Done()
	select {
	case d.switchCancel <- struct{}{}:
	default:
	}
	return store.SwitchState{}, ctx.Err()
}

// TestAudit080WaitDoesNotBlockSIGTERMOnSlowMaintenance verifies that slow PurgeExpiredRRsets
// and checkSwitchExpiry DB operations never block s.wait from returning immediately on SIGTERM
// and have their contexts canceled as soon as shutdown starts (V22).
func TestAudit080WaitDoesNotBlockSIGTERMOnSlowMaintenance(t *testing.T) {
	st, err := store.Open(t.Context(), t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()

	slowDB := &slowMaintenanceDB{
		database:      st,
		purgeStarted:  make(chan struct{}, 1),
		purgeCanceled: make(chan struct{}, 1),
		switchStarted: make(chan struct{}, 1),
		switchCancel:  make(chan struct{}, 1),
	}

	logger, err := ulog.New(ulog.Options{
		Server:  "ns1",
		Level:   ulog.LevelInfo,
		Stdout:  io.Discard,
		Service: []ulog.Destination{ulog.DestStdout},
	})
	must(t, err)
	defer func() { _ = logger.Shutdown(t.Context()) }()

	sys := newSystem(io.Discard, io.Discard)
	sys.expiryCheckInterval = 20 * time.Millisecond
	pastDeadline := time.Now().UTC().Add(-time.Minute)
	sigs := &signals{
		stop:   make(chan os.Signal, 1),
		reload: make(chan os.Signal, 1),
	}
	srv := &server{
		sys:           sys,
		logger:        logger,
		sigs:          sigs,
		db:            slowDB,
		queryLogUntil: &pastDeadline,
	}

	waitDone := make(chan os.Signal, 1)
	go func() {
		waitDone <- srv.wait(context.Background())
	}()

	// Wait until purgeExpiredRRsets is actively blocked in SQLite.
	select {
	case <-slowDB.purgeStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for purgeExpiredRRsets to start")
	}

	// Send SIGTERM while purgeExpiredRRsets is still blocked: s.wait must return immediately
	// (well below the 5s expiryPurgeTimeout) and cancel the background context.
	t0 := time.Now()
	sigs.stop <- syscall.SIGTERM
	select {
	case sig := <-waitDone:
		if sig != syscall.SIGTERM {
			t.Fatalf("wait returned %v, want SIGTERM", sig)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("s.wait blocked on slow purgeExpiredRRsets instead of exiting promptly on SIGTERM")
	}
	if elapsed := time.Since(t0); elapsed > 500*time.Millisecond {
		t.Fatalf("s.wait took %v to return on SIGTERM, want < 500ms", elapsed)
	}
	select {
	case <-slowDB.purgeCanceled:
	case <-time.After(1 * time.Second):
		t.Fatal("purgeExpiredRRsets context was not canceled on SIGTERM")
	}
	srv.waitBgWG.Wait()
}

// TestTrackedDatabaseTransferAndCatalogMetrics verifies that SetZoneTransferConfig and
// SetCatalogMembers record udns_edits_total and udns_conflicts_total (C-05).
func TestTrackedDatabaseTransferAndCatalogMetrics(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	must(t, err)
	defer func() { _ = st.Close() }()

	var edits metrics.EditCounters
	td := &trackedDatabase{database: st, edits: &edits}

	// Create a primary zone and a catalog zone via underlying store so counters start at zero.
	primZone, err := dns.ParseName("xfr-metrics.example.")
	must(t, err)
	primSOA, err := dns.ParseRRset(primZone, dns.TypeSOA, 3600, []string{"ns1.xfr-metrics.example. hostmaster.xfr-metrics.example. 1 7200 3600 1209600 300"}, primZone)
	must(t, err)
	primNS, err := dns.ParseRRset(primZone, dns.TypeNS, 3600, []string{"ns1.xfr-metrics.example."}, primZone)
	must(t, err)
	catZone, err := dns.ParseName("cat-metrics.example.")
	must(t, err)
	catSets, err := store.BuildCatalogRRsets(catZone, nil, "", "ns1.cat-metrics.example.", "hostmaster.cat-metrics.example.")
	must(t, err)
	seed := []store.EditItem{
		{Key: store.ZoneKey(primZone), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{})}},
		{Key: store.RRsetKey(primZone, primZone, dns.TypeSOA), Value: store.Value{RRset: &primSOA}},
		{Key: store.RRsetKey(primZone, primZone, dns.TypeNS), Value: store.Value{RRset: &primNS}},
		{Key: store.ZoneKey(catZone), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{Kind: store.ZoneKindCatalog})}},
	}
	for _, cs := range catSets {
		cp := cs
		seed = append(seed, store.EditItem{Key: store.RRsetKey(catZone, cs.Name, cs.Type), Value: store.Value{RRset: &cp}})
	}
	_, err = st.Commit(ctx, store.Edit{Source: store.SourceCLI, Author: "test", Items: seed})
	must(t, err)

	primZI, ok := st.ZoneInfo(store.ZoneKey(primZone))
	if !ok {
		t.Fatal("primary zone missing")
	}
	catZI, ok := st.ZoneInfo(store.ZoneKey(catZone))
	if !ok {
		t.Fatal("catalog zone missing")
	}

	// 1. SetZoneTransferConfig success -> udns_edits_total{source="api"} +1.
	_, err = td.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
		Zone:   store.ZoneKey(primZone),
		Base:   primZI.Version,
		Kind:   store.ZoneKindPrimary,
		Author: "admin",
		Source: store.SourceAPI,
		Transfer: &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"192.0.2.0/24"}, Transports: []string{"tcp"}}},
		},
	})
	must(t, err)

	// 2. SetZoneTransferConfig stale Base -> ConflictError and udns_conflicts_total +1.
	if _, err := td.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
		Zone:   store.ZoneKey(primZone),
		Base:   primZI.Version,
		Kind:   store.ZoneKindPrimary,
		Author: "admin",
		Source: store.SourceAPI,
	}); err == nil {
		t.Fatal("expected ConflictError on stale SetZoneTransferConfig")
	}

	// 3. SetCatalogMembers success -> udns_edits_total{source="web"} +1.
	_, err = td.SetCatalogMembers(ctx, store.CatalogMembersChange{
		Zone:    store.ZoneKey(catZone),
		Base:    catZI.Version,
		Members: []store.CatalogMember{{Zone: "m1.example", Group: "eu"}},
		Author:  "admin",
		Source:  store.SourceWeb,
	})
	must(t, err)

	// 4. SetCatalogMembers stale Base -> ConflictError and udns_conflicts_total +1.
	if _, err := td.SetCatalogMembers(ctx, store.CatalogMembersChange{
		Zone:    store.ZoneKey(catZone),
		Base:    catZI.Version,
		Members: []store.CatalogMember{{Zone: "m2.example"}},
		Author:  "admin",
		Source:  store.SourceWeb,
	}); err == nil {
		t.Fatal("expected ConflictError on stale SetCatalogMembers")
	}

	var reg metrics.Registry
	reg.Register(metrics.EditsCollector(func() metrics.EditStats { return edits.Snapshot(0) }))
	var buf bytes.Buffer
	_, err = reg.WriteTo(&buf)
	must(t, err)
	text := buf.String()
	for _, want := range []string{
		`udns_edits_total{source="api"} 1`,
		`udns_edits_total{source="web"} 1`,
		`udns_conflicts_total 2`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics output missing %q:\n%s", want, text)
		}
	}
}

// Compile-time check that unused imports stay clean and types match.
var _ = netip.Addr{}
var _ = dns.TypeA
var _ = backup.Verify
