package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/api/contract"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestCheckCoverage(t *testing.T) {
	c, err := loadContractYAML(filepath.Join("..", "..", "openapi.yaml"))
	if err != nil {
		t.Fatalf("loadContractYAML: %v", err)
	}
	if err := checkCoverage(c, activeOperations, pendingOperations); err != nil {
		t.Fatalf("current openapi.yaml must pass checkCoverage: %v", err)
	}

	// Missing route in activeOperations must fail.
	missing := make(map[string]opBuilder, len(activeOperations)-1)
	for k, v := range activeOperations {
		if k != "getStatus" {
			missing[k] = v
		}
	}
	if err := checkCoverage(c, missing, pendingOperations); err == nil || !strings.Contains(err.Error(), "getStatus") {
		t.Fatalf("missing active operation should fail naming getStatus, got: %v", err)
	}

	// Adding a brand-new operation to the contract without a matrix row must fail.
	extraContract := &contract.Contract{
		Operations: append(append([]*contract.Operation(nil), c.Operations...), &contract.Operation{
			ID:     "newUnmappedRoute",
			Method: http.MethodGet,
			Path:   "/unmapped",
			Phase:  "F2",
		}),
	}
	if err := checkCoverage(extraContract, activeOperations, pendingOperations); err == nil || !strings.Contains(err.Error(), "newUnmappedRoute") {
		t.Fatalf("new route in openapi.yaml without matrix row must fail, got: %v", err)
	}

	// An F2 route placed in pending must fail.
	badPending := make(map[string]string, len(pendingOperations)+1)
	for k, v := range pendingOperations {
		badPending[k] = v
	}
	badPending["getStatus"] = "F3"
	if err := checkCoverage(c, missing, badPending); err == nil || !strings.Contains(err.Error(), "phase F2") {
		t.Fatalf("F2 route in pending must fail, got: %v", err)
	}

	// An F3 route placed in pending must also fail now that F3 routes are active.
	missingF3 := make(map[string]opBuilder, len(activeOperations)-1)
	for k, v := range activeOperations {
		if k != "listTsigKeys" {
			missingF3[k] = v
		}
	}
	badPendingF3 := make(map[string]string, len(pendingOperations)+1)
	for k, v := range pendingOperations {
		badPendingF3[k] = v
	}
	badPendingF3["listTsigKeys"] = "F3"
	if err := checkCoverage(c, missingF3, badPendingF3); err == nil || !strings.Contains(err.Error(), "phase F3") {
		t.Fatalf("F3 route in pending must fail, got: %v", err)
	}

	// Stale entries in active or pending must fail.
	staleActive := make(map[string]opBuilder, len(activeOperations)+1)
	for k, v := range activeOperations {
		staleActive[k] = v
	}
	staleActive["doesNotExist"] = activeOperations["getStatus"]
	if err := checkCoverage(c, staleActive, pendingOperations); err == nil || !strings.Contains(err.Error(), "doesNotExist") {
		t.Fatalf("stale active entry must fail, got: %v", err)
	}

	stalePending := make(map[string]string, len(pendingOperations)+1)
	for k, v := range pendingOperations {
		stalePending[k] = v
	}
	stalePending["stalePendingOp"] = "F4"
	if err := checkCoverage(c, activeOperations, stalePending); err == nil || !strings.Contains(err.Error(), "stalePendingOp") {
		t.Fatalf("stale pending entry must fail, got: %v", err)
	}
}

func TestReverseProxyPreservesEncodedSlash(t *testing.T) {
	var gotRawPath, gotProto, gotFor string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRawPath = r.URL.EscapedPath()
		gotProto = r.Header.Get("X-Forwarded-Proto")
		gotFor = r.Header.Get("X-Forwarded-For")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(reverseProxy(u, "https"))
	defer proxy.Close()

	client := newHTTPClient(5 * time.Second)
	resp, err := rawRequest(t.Context(), client, http.MethodGet, proxy.URL,
		"/api/v1/zones/0%2F25.2.0.192.in-addr.arpa", http.Header{"X-Forwarded-For": {"198.51.100.7"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if gotRawPath != "/api/v1/zones/0%2F25.2.0.192.in-addr.arpa" {
		t.Fatalf("upstream got escaped path %q, want %%2F preserved", gotRawPath)
	}
	if gotProto != "https" {
		t.Fatalf("X-Forwarded-Proto = %q, want https", gotProto)
	}
	if gotFor != "198.51.100.7" {
		t.Fatalf("X-Forwarded-For = %q, want 198.51.100.7", gotFor)
	}
}

func TestCertificatesAndCLI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"cert", "-dir", dir, "-hosts", "server,127.0.0.1"}, &out); err != nil {
		t.Fatalf("cert subcommand: %v", err)
	}
	for _, f := range []string{"cert.pem", "key.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("expected %s: %v", f, err)
		}
	}

	out.Reset()
	if err := runMain(t.Context(), []string{"proc-mem"}, &out); err != nil {
		t.Fatalf("proc-mem: %v", err)
	}
	if !strings.Contains(out.String(), "VmHWM=") {
		t.Fatalf("proc-mem output missing VmHWM: %q", out.String())
	}

	// CLI error paths.
	for _, args := range [][]string{
		{},
		{"unknown"},
		{"cert"},
		{"proxy"},
		{"check-published"},
		{"run"},
	} {
		if err := runMain(t.Context(), args, io.Discard); err == nil {
			t.Errorf("runMain(%v) should fail", args)
		}
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRunProxyLifecycle(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out lockedBuffer
	done := make(chan error, 1)
	go func() {
		done <- runProxy(ctx, "127.0.0.1:0", "127.0.0.1:0", upstream.URL, &out)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "proxy: listening") {
		select {
		case err := <-done:
			t.Fatalf("runProxy exited before listening: err=%v output=%q", err, out.String())
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			cancel()
			err := <-done
			t.Fatalf("timed out waiting for proxy: listening (shutdown err=%v); output=%q", err, out.String())
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runProxy: %v", err)
	}
}

func TestLoginBurstAndDNSProbe(t *testing.T) {
	// Start a minimal in-process UDP DNS responder for example.com.
	zone, err := dns.ParseName("example.com.")
	if err != nil {
		t.Fatal(err)
	}
	soaData, err := dns.ParseData(dns.TypeSOA, "ns1.example.com. hostmaster.example.com. 1 3600 600 86400 60", zone)
	if err != nil {
		t.Fatal(err)
	}
	soaSet, err := dns.NewRRset(zone, dns.TypeSOA, 60, [][]byte{soaData})
	if err != nil {
		t.Fatal(err)
	}
	nsData, err := dns.ParseData(dns.TypeNS, "ns1.example.com.", zone)
	if err != nil {
		t.Fatal(err)
	}
	nsSet, err := dns.NewRRset(zone, dns.TypeNS, 60, [][]byte{nsData})
	if err != nil {
		t.Fatal(err)
	}
	z, probs := dns.NewZone(zone, []dns.RRset{soaSet, nsSet})
	if z == nil {
		t.Fatalf("NewZone failed: %v", probs)
	}
	zones := dns.NewZones([]*dns.Zone{z})
	logger, err := ulog.New(ulog.Options{Server: "test", Stdout: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()

	var dnsLn *dnsserver.Listener
	for range 10 {
		dnsLn, err = dnsserver.Listen(t.Context(), dnsserver.Options{
			Address: "127.0.0.1:0",
			Handler: dnsserver.NewResponder(staticZones{zones}, logger).Respond,
			Logger:  logger,
		})
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dnsLn.Shutdown(context.Background()) }()

	// Mock login server: first 32 succeed/401, rest return 503 overloaded.
	var seen atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := seen.Add(1)
		var body struct {
			Username string `json:"username"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if n > 32 {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":"overloaded","detail":"busy","status":503}`))
			return
		}
		time.Sleep(10 * time.Millisecond)
		if strings.HasPrefix(body.Username, "burst-valid-") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"username":"ok"}`))
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"invalid_credentials","detail":"bad","status":401}`))
	}))
	defer srv.Close()

	var out bytes.Buffer
	res, err := runLoginBurst(t.Context(), loginBurstConfig{
		baseURL:     srv.URL,
		dnsAddr:     dnsLn.Addrs()[0].String(),
		zoneName:    "example.com",
		validUsers:  []string{"burst-valid-0", "burst-valid-1"},
		validPass:   "secret-password-1234",
		totalLogins: 50,
		client:      newHTTPClient(10 * time.Second),
		out:         &out,
	})
	if err != nil {
		t.Fatalf("runLoginBurst: %v\n%s", err, out.String())
	}
	if res.succeeded+res.rejected != 32 || res.overloaded != 18 || res.dnsQueries == 0 {
		t.Fatalf("unexpected burst result: %+v", res)
	}
}

type staticZones struct{ z *dns.Zones }

func (s staticZones) Zones() *dns.Zones { return s.z }

func TestCheckPublishedAndInProcessMatrix(t *testing.T) {
	// Build a real in-process API server behind our real reverse proxy so the full role matrix,
	// %2F handling, and X-UDNS-Account logic run during `make check` without Docker.
	dir := t.TempDir()
	db, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	logger, err := ulog.New(ulog.Options{Server: "test", Stdout: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()

	signer := dnsserver.NewSigner(dnsserver.SignerOptions{Store: db, Logger: logger})
	if err := signer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signer.Shutdown(context.Background()) }()

	authMgr := auth.New(db, auth.Options{SessionIdle: time.Hour, SessionMax: 24 * time.Hour})
	defer authMgr.Close()
	const initPass = "initial-secret-passphrase-2026"
	if _, err := authMgr.CreateFirstAdministrator(t.Context(), "admin", config.NewSecret(initPass)); err != nil {
		t.Fatal(err)
	}
	// Seed two peer servers so listServers returns items and removeServer executes real 204 deletions
	// for both administrator session and administrator token actors in the role matrix.
	for i, id := range []string{"peer000000000001", "peer000000000002"} {
		data, err := json.Marshal(api.ServerData{
			Name:      "ns-peer-" + string(rune('1'+i)),
			Addresses: []string{"192.0.2.2:2054"},
			Software:  "0.0.4",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Commit(t.Context(), authMgr.Operator().Edit(store.EditItem{
			Key:   store.Key{Kind: store.KindServer, ID: id},
			Value: store.Value{Data: data},
		})); err != nil {
			t.Fatal(err)
		}
	}

	tm := dnsserver.NewTransferManager(dnsserver.TransferOptions{Store: db})
	// Listen for API on HTTP and HTTPS. Trust 127.0.0.1 ONLY on the proxied server.
	apiHandler := api.New(api.Options{
		Store:          db,
		Signer:         signer,
		Transfers:      tm,
		Auth:           authMgr,
		Logger:         logger,
		Server:         "test-server",
		Started:        time.Now(),
		SessionMax:     24 * time.Hour,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	})

	upstream := httptest.NewServer(apiHandler)
	defer upstream.Close()
	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	proxyHTTPS := httptest.NewTLSServer(reverseProxy(upURL, "https"))
	defer proxyHTTPS.Close()
	proxyHTTP := httptest.NewServer(reverseProxy(upURL, "http"))
	defer proxyHTTP.Close()

	// Unproxied direct server without trusted proxies (simulates untrusted remote peer via X-Forwarded-Proto refusal).
	directAPI := api.New(api.Options{
		Store:      db,
		Signer:     signer,
		Auth:       authMgr,
		Logger:     logger,
		Server:     "test-direct",
		Started:    time.Now(),
		SessionMax: 24 * time.Hour,
	})
	// Wrap directHTTP to look like a non-loopback peer (192.0.2.50) so HTTP login is refused.
	directHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.RemoteAddr = "192.0.2.50:44444"
		directAPI.ServeHTTP(w, r2)
	}))
	defer directHTTP.Close()

	certPEM, keyPEM, err := generateCertificate("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	tlsLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	directHTTPS := &http.Server{
		Handler:           directAPI,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{tlsCert}},
	}
	go func() { _ = directHTTPS.Serve(tls.NewListener(tlsLn, directHTTPS.TLSConfig)) }()
	defer func() { _ = directHTTPS.Close() }()
	directHTTPSURL := "https://" + tlsLn.Addr().String()

	var out bytes.Buffer
	if err := checkPublished(t.Context(), directHTTP.URL, directHTTPSURL, "admin", initPass, &out); err != nil {
		t.Fatalf("checkPublished: %v", err)
	}

	c, err := loadContractYAML(filepath.Join("..", "..", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	r := &runner{
		contract:    c,
		client:      newHTTPClient(30 * time.Second),
		pacer:       newPacer(55 * time.Millisecond),
		proxyHTTPS:  proxyHTTPS.URL,
		proxyHTTP:   proxyHTTP.URL,
		directHTTP:  directHTTP.URL,
		directHTTPS: directHTTPSURL,
		adminUser:   "admin",
		adminPass:   initPass,
		out:         &out,
	}
	if err := r.runAll(t.Context(), false); err != nil {
		t.Fatalf("runAll: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "matrix passed") {
		t.Fatalf("expected matrix passed in output:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "session and bearer token") {
		t.Fatalf("expected session and bearer token transport check in output:\n%s", out.String())
	}
}

func TestCheckInsecureAuthRefusedDetectsLeak(t *testing.T) {
	// If a server mistakenly accepts session cookies or Bearer tokens over plain HTTP (returning
	// 200 or 401 instead of 403 insecure_connection), checkInsecureAuthRefused must fail.
	allowSession := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"insecure_connection","detail":"https only","status":403}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer allowSession.Close()

	allowToken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"insecure_connection","detail":"https only","status":403}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer allowToken.Close()

	r := &runner{client: newHTTPClient(5 * time.Second)}
	if err := r.checkInsecureAuthRefused(t.Context(), "leak-session", allowSession.URL, "sess", "tok", "", nil); err == nil || !strings.Contains(err.Error(), "session") {
		t.Fatalf("expected failure when session over HTTP is not refused, got: %v", err)
	}
	if err := r.checkInsecureAuthRefused(t.Context(), "leak-token", allowToken.URL, "sess", "tok", "", nil); err == nil || !strings.Contains(err.Error(), "bearer token") {
		t.Fatalf("expected failure when bearer token over HTTP is not refused, got: %v", err)
	}
}
