package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/mcp"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
	"github.com/patrickbrandao/udns-server/web"
)

func TestParseAndDiffMetrics(t *testing.T) {
	beforeText := `
# HELP udns_dnssec_zones Zones
udns_dnssec_zones{state="signed"} 500
udns_dnssec_pending_signatures 0
udns_sync_snapshots_received_total 1
udns_http_connections_refused_total{service="http"} 2
udns_dns_answer_seconds_bucket{transport="udp",le="0.0001"} 10
udns_dns_answer_seconds_bucket{transport="udp",le="0.001"} 90
udns_dns_answer_seconds_bucket{transport="udp",le="0.005"} 100
udns_dns_answer_seconds_bucket{transport="udp",le="+Inf"} 100
udns_dns_answer_seconds_sum{transport="udp"} 0.005
udns_dns_answer_seconds_count{transport="udp"} 100
udns_dns_answers_total{transport="udp",type="A",rcode="SERVFAIL"} 0
udns_dns_limited_answers_total{action="dropped"} 0
`
	afterText := `
udns_dnssec_zones{state="signed"} 500
udns_dnssec_pending_signatures 0
udns_sync_snapshots_received_total 1
udns_http_connections_refused_total{service="http"} 8
udns_dns_answer_seconds_bucket{transport="udp",le="0.0001"} 110
udns_dns_answer_seconds_bucket{transport="udp",le="0.001"} 1080
udns_dns_answer_seconds_bucket{transport="udp",le="0.005"} 1100
udns_dns_answer_seconds_bucket{transport="udp",le="+Inf"} 1100
udns_dns_answer_seconds_sum{transport="udp"} 0.025
udns_dns_answer_seconds_count{transport="udp"} 1100
udns_dns_answers_total{transport="udp",type="A",rcode="SERVFAIL"} 0
udns_dns_limited_answers_total{action="dropped"} 0
`
	before := parseMetrics(beforeText)
	after := parseMetrics(afterText)
	if before.signedZones != 500 || before.pendingSigs != 0 || before.snapshotsReceived != 1 || before.apiConnsRefused != 2 {
		t.Fatalf("unexpected before snapshot: %+v", before)
	}
	if after.apiConnsRefused != 8 {
		t.Fatalf("after.apiConnsRefused = %d, want 8", after.apiConnsRefused)
	}
	diff := diffDNSStats(before, after)
	if diff.count != 1000 {
		t.Fatalf("count = %d, want 1000", diff.count)
	}
	if diff.meanUS < 19.9 || diff.meanUS > 20.1 {
		t.Fatalf("meanUS = %.2f, want ~20", diff.meanUS)
	}
	if diff.pctLE5ms != 100 {
		t.Fatalf("pctLE5ms = %.2f, want 100", diff.pctLE5ms)
	}
	if diff.p99MS <= 0 || diff.p99MS > 5.0 {
		t.Fatalf("p99MS = %.4f, want in (0, 5.0]", diff.p99MS)
	}
	if zero := diffDNSStats(after, after); zero.count != 0 {
		t.Fatalf("expected zero diff, got %+v", zero)
	}
}

func TestStatsAndHelperFunctions(t *testing.T) {
	if percentileMS(nil, 99) != 0 || maxMS(nil) != 0 || pctLE(nil, time.Second) != 0 {
		t.Fatal("empty slices must return 0")
	}
	samples := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 100 * time.Millisecond, 1500 * time.Millisecond}
	if p50 := percentileMS(samples, 50); p50 != 20 {
		t.Fatalf("p50 = %.1f, want 20", p50)
	}
	if m := maxMS(samples); m != 1500 {
		t.Fatalf("max = %.1f, want 1500", m)
	}
	if p := pctLE(samples, time.Second); p != 75 {
		t.Fatalf("pctLE(1s) = %.1f, want 75", p)
	}
	if !isHTMLResponse(rawHTTPResp{ContentType: "text/html; charset=utf-8"}) {
		t.Fatal("text/html must be detected as HTML")
	}
	if !isHTMLResponse(rawHTTPResp{Body: "<!DOCTYPE html><html></html>"}) {
		t.Fatal("HTML body must be detected as HTML")
	}
	if isHTMLResponse(rawHTTPResp{ContentType: "application/problem+json", Body: `{"code":"route_not_found"}`}) {
		t.Fatal("problem JSON must not be detected as HTML")
	}
	if err := expectProblem(403, []byte(`{"code":"insecure_connection"}`), 403, "insecure_connection"); err != nil {
		t.Fatalf("expectProblem valid failed: %v", err)
	}
	if err := expectProblem(401, []byte(`{"code":"insecure_connection"}`), 403, "insecure_connection"); err == nil {
		t.Fatal("expectProblem wrong status must fail")
	}
	if err := expectProblem(403, []byte(`{"code":"other"}`), 403, "insecure_connection"); err == nil {
		t.Fatal("expectProblem wrong code must fail")
	}
	if err := expectProblem(403, []byte(`not-json`), 403, "insecure_connection"); err == nil {
		t.Fatal("expectProblem invalid JSON must fail")
	}
}

func TestEvalSLAFunctions(t *testing.T) {
	goodNode := nodeBenchResult{
		Node:           "ns1",
		Queries:        88000,
		AchievedQPS:    10500,
		ServerPctLE5MS: 99.9,
		ServerP99MS:    0.5,
	}
	if err := evalNodeBenchResult(goodNode, 10000, 0); err != nil {
		t.Fatalf("good node must pass: %v", err)
	}
	badNode := goodNode
	badNode.AchievedQPS = 9000
	badNode.Errors = 1
	badNode.MissingRRSIG = 1
	badNode.ServerServfail = 1
	badNode.ServerLimited = 1
	badNode.ServerPctLE5MS = 98.0
	badNode.ServerP99MS = 6.0
	if err := evalNodeBenchResult(badNode, 10000, 0); err == nil {
		t.Fatal("bad node must fail")
	}
	if err := evalNodeBenchResult(nodeBenchResult{Node: "ns0"}, 10000, 0); err == nil {
		t.Fatal("zero queries node must fail")
	}

	goodCluster := scaleClusterSummary{
		SimulAggregateQPS: 12000,
		MinNodePctLE5MS:   99.8,
		APIReads:          200,
		APIReadP99MS:      15.0,
		APIWrites:         100,
		APIWriteP99MS:     30.0,
		PropEdits:         100,
		PropPerPeerLE1S:   100.0,
		PropAllPeersLE1S:  99.5,
	}
	if err := evalScaleClusterSummary(goodCluster, 0, 0, 0); err != nil {
		t.Fatalf("good cluster must pass: %v", err)
	}
	badCluster := goodCluster
	badCluster.SimulDNSErrors = 1
	badCluster.SimulMissingRRSIG = 1
	badCluster.SimulServfail = 1
	badCluster.MinNodePctLE5MS = 95.0
	badCluster.APIReadP99MS = 120.0
	badCluster.APIWriteP99MS = 350.0
	badCluster.PropTimeouts = 1
	badCluster.PropPerPeerLE1S = 95.0
	badCluster.PropAllPeersLE1S = 95.0
	if err := evalScaleClusterSummary(badCluster, 0, 0, 0); err == nil {
		t.Fatal("bad cluster must fail")
	}
	if err := evalScaleClusterSummary(scaleClusterSummary{}, 0, 0, 0); err == nil {
		t.Fatal("empty cluster must fail")
	}

	goodRoll := rollingStats{LogicalQueries: 500, FailedQueries: 0, Failovers: 40, APIEdits: 5}
	if err := evalRollingResult(goodRoll, 200); err != nil {
		t.Fatalf("good rolling must pass: %v", err)
	}
	badRoll := rollingStats{LogicalQueries: 10, FailedQueries: 1, Failovers: 0, APIEdits: 0, FirstFailure: "timeout"}
	if err := evalRollingResult(badRoll, 200); err == nil {
		t.Fatal("bad rolling must fail")
	}
}

func TestSeedAndCertAndRunMainCLI(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	var buf bytes.Buffer

	// Test seed subcommand with small zone/host count.
	if err := runMain(ctx, []string{"seed", "-dir", dir, "-zones", "2", "-hosts", "4", "-admin-pass", "mvp-unit-pass-1111"}, &buf); err != nil {
		t.Fatalf("seed failed: %v", err)
	}
	if !strings.Contains(buf.String(), "seeded 2 signed zones (14 records)") {
		t.Fatalf("unexpected seed output: %s", buf.String())
	}

	// Verify seeded database opens and contains the 2 zones.
	db, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatalf("open seeded store: %v", err)
	}
	if got := len(db.ZoneInfos()); got != 2 {
		_ = db.Close()
		t.Fatalf("seeded zones = %d, want 2", got)
	}
	_ = db.Close()

	// Test cert subcommand.
	certDir := filepath.Join(t.TempDir(), "certs")
	if err := runMain(ctx, []string{"cert", "-dir", certDir, "-hosts", "ns1,127.0.0.1"}, &buf); err != nil {
		t.Fatalf("cert failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(certDir, "cert.pem")); err != nil {
		t.Fatalf("cert.pem missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(certDir, "key.pem")); err != nil {
		t.Fatalf("key.pem missing: %v", err)
	}

	// Test proc-mem subcommand (without a tight cgroup ceiling since test-linux runs all packages in one cgroup).
	buf.Reset()
	if err := runMain(ctx, []string{"proc-mem", "-label", "unit"}, &buf); err != nil {
		t.Fatalf("proc-mem failed: %v", err)
	}
	if !strings.Contains(buf.String(), "mvp [unit]: memory:") {
		t.Fatalf("unexpected proc-mem output: %s", buf.String())
	}

	// Test CLI error handling for missing args/flags.
	badInvocations := [][]string{
		{},
		{"unknown-cmd"},
		{"seed"},
		{"cert"},
		{"hold-conns"},
		{"check-published"},
		{"security"},
		{"scale-bench", "-config", filepath.Join(dir, "missing.json")},
		{"scale-outage", "-config", filepath.Join(dir, "missing.json")},
		{"scale-converge", "-config", filepath.Join(dir, "missing.json")},
		{"rolling-wait", "-config", filepath.Join(dir, "missing.json")},
	}
	for _, args := range badInvocations {
		if err := runMain(ctx, args, io.Discard); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}
}

// testNodeHarness spins up a real in-process udns-server stack (store + signer + DNS UDP +
// API + MCP + Web + metrics) for fast, deterministic unit tests of test/mvp logic.
type testNodeHarness struct {
	dir        string
	db         *store.Store
	signer     *dnsserver.Signer
	dnsLn      *dnsserver.Listener
	httpSrv    *httptest.Server
	httpsSrv   *httptest.Server
	metricsSrv *httptest.Server
	dnsAddr    string
	adminPass  string
}

func startTestNodeHarness(t *testing.T, numZones, numHosts int, trustedProxies []netip.Prefix) *testNodeHarness {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	adminPass := "mvp-harness-pass-1111"

	if numZones > 0 {
		if err := seedScaleDatabase(ctx, seedOptions{
			dir:       dir,
			numZones:  numZones,
			numHosts:  numHosts,
			adminUser: "admin",
			adminPass: adminPass,
			out:       io.Discard,
		}); err != nil {
			t.Fatalf("seed harness: %v", err)
		}
	}

	db, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if numZones == 0 {
		if err := seedAdminAccount(ctx, db, "admin", adminPass); err != nil {
			_ = db.Close()
			t.Fatalf("seed admin: %v", err)
		}
	}
	if err := db.MarkFirstCopyDone(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("mark first copy done: %v", err)
	}

	logger, err := ulog.New(ulog.Options{Server: "unit-node", Level: ulog.LevelError, Stdout: io.Discard})
	if err != nil {
		_ = db.Close()
		t.Fatalf("new logger: %v", err)
	}

	authMgr := auth.New(db, auth.Options{SessionIdle: time.Hour, SessionMax: 24 * time.Hour})
	signer := dnsserver.NewSigner(dnsserver.SignerOptions{Store: db, Logger: logger})
	if err := signer.Start(ctx); err != nil {
		authMgr.Close()
		_ = logger.Shutdown(context.Background())
		_ = db.Close()
		t.Fatalf("start signer: %v", err)
	}

	var dnsLn *dnsserver.Listener
	for range 10 {
		dnsLn, err = dnsserver.Listen(ctx, dnsserver.Options{
			Address: "127.0.0.1:0",
			Handler: dnsserver.NewResponder(db, logger).Respond,
			Logger:  logger,
		})
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("listen dns: %v", err)
	}

	var reg metrics.Registry
	var health metrics.Health
	health.SetReady(true)
	reg.Register(&health, metrics.DNSCollector(dnsLn.Stats), metrics.DNSSECCollector(signer.Stats))

	apiH := api.New(api.Options{
		Store:          db,
		Signer:         signer,
		Auth:           authMgr,
		Logger:         logger,
		Server:         "unit-node",
		Started:        time.Now(),
		SessionMax:     24 * time.Hour,
		TrustedProxies: trustedProxies,
		Waiting:        health.Waiting,
	})
	mcpH := mcp.New(mcp.Options{
		Store:          db,
		Signer:         signer,
		Auth:           authMgr,
		Logger:         logger,
		Server:         "unit-node",
		Version:        "0.1.0-test",
		Started:        time.Now(),
		TrustedProxies: trustedProxies,
		Waiting:        health.Waiting,
	})
	pageH := web.Handler()
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		clean := filepath.ToSlash(filepath.Clean("/" + p))
		if p == "/mcp" || strings.HasPrefix(p, "/mcp/") || clean == "/mcp" || strings.HasPrefix(clean, "/mcp/") {
			mcpH.ServeHTTP(w, r)
			return
		}
		api.Site(apiH, pageH).ServeHTTP(w, r)
	})

	httpSrv := httptest.NewServer(site)
	httpsSrv := httptest.NewTLSServer(site)
	metricsSrv := httptest.NewServer(metrics.Handler(&reg, &health))

	h := &testNodeHarness{
		dir:        dir,
		db:         db,
		signer:     signer,
		dnsLn:      dnsLn,
		httpSrv:    httpSrv,
		httpsSrv:   httpsSrv,
		metricsSrv: metricsSrv,
		dnsAddr:    dnsLn.Addrs()[0].String(),
		adminPass:  adminPass,
	}
	t.Cleanup(func() {
		httpSrv.Close()
		httpsSrv.Close()
		metricsSrv.Close()
		_ = dnsLn.Shutdown(context.Background())
		_ = signer.Shutdown(context.Background())
		authMgr.Close()
		_ = logger.Shutdown(context.Background())
		_ = db.Close()
	})
	return h
}

func TestDNSWorkloadFailoverAndScaleFlow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	h := startTestNodeHarness(t, 2, 4, nil)
	client := newAPIClient(5 * time.Second)
	node := nodeInfo{
		Name:       "ns1",
		DNSAddr:    h.dnsAddr,
		HTTPSURL:   h.httpsSrv.URL,
		HTTPURL:    h.httpSrv.URL,
		MetricsURL: h.metricsSrv.URL,
	}

	// Wait until both zones are signed.
	if _, err := waitClusterReadyAndSync(ctx, client, []nodeInfo{node}, "", 2, 0, 15*time.Second); err != nil {
		t.Fatalf("wait ready/signed: %v", err)
	}

	pool, err := buildScaleQueryPool(2, 4)
	if err != nil {
		t.Fatalf("buildScaleQueryPool: %v", err)
	}
	lats, total, errs, miss, err := runDNSWorkload(ctx, h.dnsAddr, pool, 400, 4, 400*time.Millisecond)
	if err != nil || total == 0 || errs > 0 || miss > 0 || len(lats) == 0 {
		t.Fatalf("runDNSWorkload failed: total=%d errs=%d miss=%d lats=%d err=%v", total, errs, miss, len(lats), err)
	}

	// Failover test: first 2 servers are closed/dead UDP ports, 3rd is our live DNS server.
	dead1 := nodeInfo{Name: "dead1", DNSAddr: "127.0.0.1:1"}
	dead2 := nodeInfo{Name: "dead2", DNSAddr: "127.0.0.1:2"}
	q := rollingQuerySpec{qname: "h00000." + mvpZoneName(0), qtype: dns.TypeA, wantRCode: dns.RCodeNoError}
	fo, err := queryGroupWithFailover(ctx, []nodeInfo{dead1, dead2, node}, 0, q, 150*time.Millisecond)
	if err != nil || fo != 2 {
		t.Fatalf("failover expected 2 failovers and success, got fo=%d err=%v", fo, err)
	}
	if _, err := queryGroupWithFailover(ctx, []nodeInfo{dead1, dead2}, 0, q, 80*time.Millisecond); err == nil {
		t.Fatal("failover with all dead servers must fail")
	}

	// Exercise scale-outage and scale-converge against two aliases of the live node + one "down" node.
	cfgPath := filepath.Join(t.TempDir(), "scale.json")
	editsPath := filepath.Join(t.TempDir(), "edits.json")
	cfg := clusterConfig{
		Nodes: []nodeInfo{
			{Name: "ns1", DNSAddr: h.dnsAddr, HTTPSURL: h.httpsSrv.URL, MetricsURL: h.metricsSrv.URL},
			{Name: "ns2", DNSAddr: h.dnsAddr, HTTPSURL: h.httpsSrv.URL, MetricsURL: h.metricsSrv.URL},
			{Name: "ns3", DNSAddr: h.dnsAddr, HTTPSURL: h.httpsSrv.URL, MetricsURL: h.metricsSrv.URL},
		},
		AdminUser:     "admin",
		AdminPass:     h.adminPass,
		ExpectedZones: 2,
		HostsPerZone:  4,
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	var out bytes.Buffer
	if err := runMain(ctx, []string{"scale-outage", "-config", cfgPath, "-down", "ns3", "-out-edits", editsPath}, &out); err != nil {
		t.Fatalf("scale-outage failed: %v", err)
	}
	// Converge checks all nodes listed in cfg (with 0 peers on standalone harness -> use single-node config for converge).
	singleCfgPath := filepath.Join(t.TempDir(), "single.json")
	cfg.Nodes = cfg.Nodes[:1]
	rawSingle, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal single config: %v", err)
	}
	if err := os.WriteFile(singleCfgPath, rawSingle, 0o600); err != nil {
		t.Fatalf("write single config: %v", err)
	}
	if err := runMain(ctx, []string{"scale-converge", "-config", singleCfgPath, "-edits", editsPath}, &out); err != nil {
		t.Fatalf("scale-converge failed: %v", err)
	}
}

func TestSecuritySuiteAndProxyAndHoldConns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Start in-process udns-server trusting loopback proxy (for proxy tests) and without trusting loopback?
	// Note: loopback is considered secure when no forwarding headers are present, so test both:
	// 1. Proxy forwarding all 12 unusual paths + XFF + XFP;
	// 2. Session body limit (413), unusual paths, burst with DNS;
	// 3. Slow-drip timeout against a fast ReadHeaderTimeout server;
	// 4. hold-conns against a connection-limited listener.
	// Test slow-drip detection against an HTTP server with a short 800ms ReadHeaderTimeout.
	slowLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("slow listen: %v", err)
	}
	slowSrv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		ReadHeaderTimeout: 800 * time.Millisecond,
	}
	go func() { _ = slowSrv.Serve(slowLn) }()
	defer func() { _ = slowSrv.Close() }()
	dur, err := checkSlowDripTimeout(ctx, "http://"+slowLn.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("checkSlowDripTimeout: %v", err)
	}
	if dur < 500*time.Millisecond || dur > 4*time.Second {
		t.Fatalf("unexpected slow-drip duration: %s", dur)
	}

	// Premature server close (< 500ms) must fail checkSlowDripTimeout.
	fastCloseLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fast-close listen: %v", err)
	}
	go func() {
		for {
			c, aerr := fastCloseLn.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	defer func() { _ = fastCloseLn.Close() }()
	if _, err := checkSlowDripTimeout(ctx, "http://"+fastCloseLn.Addr().String(), 5*time.Second); err == nil {
		t.Fatal("checkSlowDripTimeout must fail when server closes prematurely (< 500ms)")
	}

	// Authenticated GET /./mcp returning 200 JSON (non-HTML) must be rejected by checkUnusualPaths.
	leakyMCP := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.RequestURI, "mcp") && r.Header.Get("Authorization") == "Bearer tok" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"not_found"}`))
	}))
	defer leakyMCP.Close()
	if err := checkUnusualPaths(ctx, leakyMCP.URL, "http://"+slowLn.Addr().String(), "", "tok"); err == nil || !strings.Contains(err.Error(), "direct-https-auth GET /./mcp") {
		t.Fatalf("checkUnusualPaths must reject HTTP 200 on authenticated GET /./mcp, got err=%v", err)
	}

	// Test runHoldConns against a listener capped at 4 simultaneous connections.
	capLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("cap listen: %v", err)
	}
	limitedLn := &testCappedListener{Listener: capLn, max: 4}
	capSrv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = capSrv.Serve(limitedLn) }()
	defer func() { _ = capSrv.Close() }()

	holdCtx, cancelHold := context.WithCancel(ctx)
	readyFile := filepath.Join(t.TempDir(), "held")
	holdErrCh := make(chan error, 1)
	go func() {
		holdErrCh <- runHoldConns(holdCtx, capLn.Addr().String(), 4, 3, readyFile, io.Discard)
	}()
	waitDeadline := time.Now().Add(5 * time.Second)
	for {
		if _, statErr := os.Stat(readyFile); statErr == nil {
			break
		}
		if time.Now().After(waitDeadline) {
			cancelHold()
			t.Fatal("hold-conns did not write readyFile")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancelHold()
	if err := <-holdErrCh; err != nil {
		t.Fatalf("runHoldConns failed: %v", err)
	}

	// Test runSecurityProxy lifecycle (start and clean shutdown on context cancel).
	proxyCtx, cancelProxy := context.WithCancel(ctx)
	proxyErrCh := make(chan error, 1)
	go func() {
		proxyErrCh <- runSecurityProxy(proxyCtx, "127.0.0.1:0", "127.0.0.1:0", "http://"+slowLn.Addr().String(), io.Discard)
	}()
	time.Sleep(100 * time.Millisecond)
	cancelProxy()
	if err := <-proxyErrCh; err != nil {
		t.Fatalf("runSecurityProxy failed: %v", err)
	}
}

func TestRollingSetupWaitAndClientUnit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Spin up a lightweight mock 3-node group where ru1/ru2/ru3 share a single real udns-server
	// backend plus a tiny status/metrics wrapper reporting 2 connected peers so rolling-setup,
	// rolling-wait and rolling-client run end-to-end in < 3 seconds without Docker.
	h := startTestNodeHarness(t, 0, 0, nil)
	clientCtx, cancelClient := context.WithCancel(ctx)
	defer cancelClient()

	var dropNode2 atomic.Bool
	var cancelOnNextPut, putCanceled atomic.Bool
	var seenUDP, droppedUDP atomic.Int64

	makeProxyNode := func(name string, drop *atomic.Bool) (*httptest.Server, *httptest.Server, string) {
		apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if drop != nil && drop.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if r.URL.Path == "/api/v1/status" && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"server":%q,"state":"synchronized","peers_total":2,"peers_connected":2,"pending_batches":0}`, name)
				return
			}
			// Deterministically cancel rolling-client while an API PUT has committed on the server
			// and its HTTP response is still in flight, verifying lastEditVal stays in sync.
			if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/rrsets/roll-edit/TXT") && cancelOnNextPut.CompareAndSwap(true, false) {
				rec := httptest.NewRecorder()
				h.httpsSrv.Config.Handler.ServeHTTP(rec, r)
				cancelClient()
				time.Sleep(50 * time.Millisecond)
				for k, vals := range rec.Header() {
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
				w.WriteHeader(rec.Code)
				_, _ = w.Write(rec.Body.Bytes())
				putCanceled.Store(true)
				return
			}
			h.httpsSrv.Config.Handler.ServeHTTP(w, r)
		}))
		metSrv := httptest.NewServer(h.metricsSrv.Config.Handler)
		dnsAddr := h.dnsAddr
		if drop != nil {
			// UDP forwarder that drops packets while drop.Load() is true to exercise real DNS failover.
			proxyCtx, cancelProxy := context.WithCancel(ctx)
			pc, err := (&net.ListenConfig{}).ListenPacket(proxyCtx, "udp", "127.0.0.1:0")
			if err != nil {
				cancelProxy()
				t.Fatalf("udp proxy: %v", err)
			}
			dnsAddr = pc.LocalAddr().String()
			proxyDone := make(chan struct{})
			go func() {
				defer close(proxyDone)
				buf := make([]byte, 2048)
				for {
					n, peer, rerr := pc.ReadFrom(buf)
					if rerr != nil {
						return
					}
					if drop.Load() {
						droppedUDP.Add(1)
						continue
					}
					seenUDP.Add(1)
					msg, qerr := forwardUDP(proxyCtx, h.dnsAddr, buf[:n])
					if qerr == nil {
						_, _ = pc.WriteTo(msg, peer)
					}
				}
			}()
			t.Cleanup(func() {
				cancelProxy()
				_ = pc.Close()
				<-proxyDone
			})
		}
		t.Cleanup(func() {
			apiSrv.Close()
			metSrv.Close()
		})
		return apiSrv, metSrv, dnsAddr
	}

	api1, met1, dns1 := makeProxyNode("ru1", nil)
	api2, met2, dns2 := makeProxyNode("ru2", &dropNode2)
	api3, met3, dns3 := makeProxyNode("ru3", nil)

	cfg := clusterConfig{
		Nodes: []nodeInfo{
			{Name: "ru1", DNSAddr: dns1, HTTPSURL: api1.URL, MetricsURL: met1.URL},
			{Name: "ru2", DNSAddr: dns2, HTTPSURL: api2.URL, MetricsURL: met2.URL},
			{Name: "ru3", DNSAddr: dns3, HTTPSURL: api3.URL, MetricsURL: met3.URL},
		},
		AdminUser: "admin",
		AdminPass: h.adminPass,
	}

	var out bytes.Buffer
	if err := runRollingSetup(ctx, cfg, "", &out); err != nil {
		t.Fatalf("runRollingSetup: %v", err)
	}
	if err := runRollingWait(ctx, cfg, "ru1", &out); err != nil {
		t.Fatalf("runRollingWait: %v", err)
	}

	seenUDP.Store(0)
	droppedUDP.Store(0)

	rollingReady := filepath.Join(t.TempDir(), "rolling-ready")
	errCh := make(chan error, 1)
	go func() {
		errCh <- runRollingClient(clientCtx, cfg, rollingReady, &out)
	}()

	waitCond := func(cond func() bool, desc string) {
		deadline := time.Now().Add(20 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				cancelClient()
				t.Fatalf("timed out waiting for %s", desc)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	// Event-driven coordination so heavy -race CPU load never races with Argon2id sign-in:
	// 1. Wait for the ready-file marker and confirm DNS queries are flowing to ru2.
	waitCond(func() bool { _, err := os.Stat(rollingReady); return err == nil }, "rolling-client ready marker")
	waitCond(func() bool { return seenUDP.Load() >= 10 }, "initial DNS queries")
	// 2. Drop ru2 until it has genuinely dropped >= 10 DNS packets (forcing failovers to ru1/ru3).
	dropNode2.Store(true)
	waitCond(func() bool { return droppedUDP.Load() >= 10 }, "dropped UDP failovers")
	// 3. Restore ru2 and let enough total queries (~250+ across 3 nodes) and API edits complete.
	dropNode2.Store(false)
	waitCond(func() bool { return seenUDP.Load() >= 90 }, "post-recovery DNS queries")
	// 4. Arm deterministic shutdown during the next in-flight API PUT so an already-committed write
	// must complete and update lastEditVal before final convergence verification.
	cancelOnNextPut.Store(true)
	waitCond(putCanceled.Load, "in-flight PUT cancellation")

	if err := <-errCh; err != nil {
		t.Fatalf("runRollingClient: %v\noutput:\n%s", err, out.String())
	}
}

func TestScaleBenchUnit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	h := startTestNodeHarness(t, 2, 4, nil)
	makeScaleMock := func(name string) (*httptest.Server, *httptest.Server) {
		apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/status" && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"server":%q,"state":"synchronized","peers_total":1,"peers_connected":1,"pending_batches":0}`, name)
				return
			}
			h.httpsSrv.Config.Handler.ServeHTTP(w, r)
		}))
		metSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			h.metricsSrv.Config.Handler.ServeHTTP(rec, r)
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			if r.URL.Path == "/metrics" {
				_, _ = w.Write([]byte("\nudns_sync_snapshots_received_total 1\n"))
			}
		}))
		t.Cleanup(func() {
			apiSrv.Close()
			metSrv.Close()
		})
		return apiSrv, metSrv
	}

	api1, met1 := makeScaleMock("ns1")
	api2, met2 := makeScaleMock("ns2")
	cfg := clusterConfig{
		Nodes: []nodeInfo{
			{Name: "ns1", DNSAddr: h.dnsAddr, HTTPSURL: api1.URL, MetricsURL: met1.URL},
			{Name: "ns2", DNSAddr: h.dnsAddr, HTTPSURL: api2.URL, MetricsURL: met2.URL},
		},
		AdminUser:        "admin",
		AdminPass:        h.adminPass,
		ExpectedZones:    2,
		HostsPerZone:     4,
		PerNodeTarget:    150,
		MinNodeQPS:       50,
		PerNodeSec:       1,
		SimulSec:         1,
		SimulTargetQPS:   100,
		Workers:          2,
		PropEdits:        2,
		MaxDNSP99MS:      500.0,
		MaxAPIReadP99MS:  2000.0,
		MaxAPIWriteP99MS: 2000.0,
	}
	var out bytes.Buffer
	if err := runScaleBench(ctx, cfg, &out); err != nil {
		t.Fatalf("runScaleBench: %v\noutput:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "mvp [scale propagation]:") {
		t.Fatalf("missing propagation summary:\n%s", out.String())
	}
}

func TestCheckPublishedAndFullSecuritySuiteUnit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Create a real harness where HTTP requests simulate arriving from a non-loopback untrusted IP
	// (so plain HTTP credentials/forged headers return 403 insecure_connection just like on a
	// real Docker network) AND a trusted proxy IP (198.51.100.10) is in TrustedProxies.
	trusted := []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}
	h := startTestNodeHarness(t, 0, 0, trusted)

	// Wrap h.httpSrv handler to simulate RemoteAddr=198.51.100.20 (untrusted client) on direct HTTP,
	// and RemoteAddr=198.51.100.10 (trusted proxy) on the proxy upstream.
	rewriteRemote := func(fakeIP string) http.Handler {
		u, _ := url.Parse(h.httpSrv.URL)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r2 := r.Clone(r.Context())
			r2.RemoteAddr = fakeIP + ":44444"
			h.httpSrv.Config.Handler.ServeHTTP(w, r2)
			_ = u
		})
	}
	directHTTP := httptest.NewUnstartedServer(rewriteRemote("198.51.100.20"))
	directHTTP.Config.ReadHeaderTimeout = 800 * time.Millisecond
	directHTTP.Start()
	defer directHTTP.Close()
	proxyUpstream := httptest.NewServer(rewriteRemote("198.51.100.10"))
	defer proxyUpstream.Close()

	upURL, _ := url.Parse(proxyUpstream.URL)
	proxyHTTP := httptest.NewServer(reverseProxy(upURL, "http"))
	defer proxyHTTP.Close()
	proxyHTTPS := httptest.NewTLSServer(reverseProxy(upURL, "https"))
	defer proxyHTTPS.Close()

	// Wrap metrics to also report udns_http_connections_refused_total = 6 so verifySecondIPUnaffected passes.
	metWrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		h.metricsSrv.Config.Handler.ServeHTTP(rec, r)
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
		if r.URL.Path == "/metrics" {
			_, _ = w.Write([]byte("\nudns_http_connections_refused_total{service=\"http\"} 6\n"))
		}
	}))
	defer metWrap.Close()

	// Exercise bootstrap password rotation via runCheckPublished.
	rotatedPhrase := "mvp-rotated-" + strings.Repeat("2", 8)
	var out bytes.Buffer
	if err := runCheckPublished(ctx, directHTTP.URL, h.httpsSrv.URL, "admin", h.adminPass, rotatedPhrase, &out); err != nil {
		t.Fatalf("runCheckPublished: %v", err)
	}

	if err := runSecuritySuite(ctx, securityOptions{
		directHTTP:    directHTTP.URL,
		directHTTPS:   h.httpsSrv.URL,
		proxyHTTP:     proxyHTTP.URL,
		proxyHTTPS:    proxyHTTPS.URL,
		dnsAddr:       h.dnsAddr,
		metricsURL:    metWrap.URL,
		user:          "admin",
		pass:          rotatedPhrase,
		checkHeld:     true,
		slowTimeout:   5 * time.Second,
		burstDuration: 500 * time.Millisecond,
		out:           &out,
	}); err != nil {
		t.Fatalf("runSecuritySuite: %v\noutput:\n%s", err, out.String())
	}
}

func forwardUDP(ctx context.Context, upstream string, pkt []byte) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", upstream)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := c.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

type testCappedListener struct {
	net.Listener
	max  int
	mu   sync.Mutex
	open int
}

func (l *testCappedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		if l.open >= l.max {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.open++
		l.mu.Unlock()
		return &testTrackedConn{Conn: c, parent: l}, nil
	}
}

type testTrackedConn struct {
	net.Conn
	parent *testCappedListener
	once   sync.Once
}

func (c *testTrackedConn) Close() error {
	c.once.Do(func() {
		c.parent.mu.Lock()
		c.parent.open--
		c.parent.mu.Unlock()
	})
	return c.Conn.Close()
}

func TestBackupLoadCheckAndSecretScan(t *testing.T) {
	ctx := context.Background()
	h := startTestNodeHarness(t, 2, 4, nil)
	dir := t.TempDir()

	// Exercise runBackupLoad with ready-file + done-file handoff against real in-process harness.
	readyFile := filepath.Join(dir, "backup-ready")
	doneFile := filepath.Join(dir, "backup-done")
	cfg := clusterConfig{
		Nodes: []nodeInfo{{
			Name:       "ns1",
			DNSAddr:    h.dnsAddr,
			HTTPSURL:   h.httpsSrv.URL,
			MetricsURL: h.metricsSrv.URL,
		}},
		AdminUser:     "admin",
		AdminPass:     h.adminPass,
		ExpectedZones: 2,
		HostsPerZone:  4,
		PerNodeTarget: 400,
		MinNodeQPS:    50,
		Workers:       4,
		MaxDNSP99MS:   50,
	}
	cfgPath := filepath.Join(dir, "cluster.json")
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(readyFile); err == nil {
				_ = os.WriteFile(doneFile, []byte("done\n"), 0o600)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	var out bytes.Buffer
	if err := runMain(ctx, []string{
		"backup-load", "-config", cfgPath, "-node", "ns1",
		"-ready-file", readyFile, "-done-file", doneFile,
		"-min-duration", "600ms", "-max-duration", "10s",
	}, &out); err != nil {
		t.Fatalf("backup-load failed: %v\noutput:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "mvp [scale-backup ns1]:") {
		t.Fatalf("unexpected backup-load output: %s", out.String())
	}
	if err := runBackupLoad(ctx, cfg, "missing-node", "", "", time.Second, 2*time.Second, io.Discard); err == nil {
		t.Error("expected error for unknown node")
	}

	// Exercise check-backup create and verify subcommands (valid + invalid).
	createJSON := filepath.Join(dir, "create.json")
	if err := os.WriteFile(createJSON, []byte(`{"backup":{"path":"/data/backups/test.udnsbak","size_bytes":4096}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runMain(ctx, []string{"check-backup", "-kind", "create", "-file", createJSON}, &out); err != nil {
		t.Fatalf("check-backup create: %v", err)
	}
	if !strings.Contains(out.String(), "/data/backups/test.udnsbak 4096") {
		t.Fatalf("unexpected check-backup create output: %q", out.String())
	}

	verifyJSON := filepath.Join(dir, "verify.json")
	if err := os.WriteFile(verifyJSON, []byte(`{"valid":true,"backup":{"zones":500,"rrsets":49500,"accounts":1,"batches":500}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runMain(ctx, []string{"check-backup", "-kind", "verify", "-file", verifyJSON, "-min-zones", "500", "-min-rrsets", "49500"}, &out); err != nil {
		t.Fatalf("check-backup verify: %v", err)
	}
	if !strings.Contains(out.String(), "valid=true zones=500 rrsets=49500") {
		t.Fatalf("unexpected check-backup verify output: %q", out.String())
	}
	if err := checkBackupCLIJSON("verify", verifyJSON, 501, 49500, io.Discard); err == nil {
		t.Error("expected verify failure when zones < minZones")
	}
	if err := checkBackupCLIJSON("unknown", verifyJSON, 1, 1, io.Discard); err == nil {
		t.Error("expected error for unknown check-backup kind")
	}
	if err := runMain(ctx, []string{"check-backup"}, io.Discard); err == nil {
		t.Error("expected error when check-backup flags missing")
	}

	// Exercise scan-secrets (clean + leak detection for password, token suffix, master.key, PEM key).
	logsDir := filepath.Join(dir, "logs")
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	masterKey := bytes.Repeat([]byte{0x5a}, 32)
	if err := os.WriteFile(filepath.Join(dataDir, "master.key"), masterKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "ns1.log"), []byte(`{"msg":"started","level":"info"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "logs", "service.log"), []byte(`{"msg":"ready"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	passCanary := "mvp-scan-pass-" + strings.Repeat("7", 8)
	tokCanary := "udns_" + strings.Repeat("c", 16)
	bkpKeyCanary := strings.Repeat("d", 64)
	secretsPath := filepath.Join(dir, "secrets.json")
	secRaw, err := json.Marshal(map[string]string{
		"admin_pass": passCanary,
		"api_token":  tokCanary,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, secRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if err := runMain(ctx, []string{
		"scan-secrets", "-logs-dir", logsDir, "-data-dir", dataDir,
		"-secrets", secretsPath, "-backup-key", bkpKeyCanary, "-min-non-empty", "2",
	}, &out); err != nil {
		t.Fatalf("clean scan-secrets failed: %v", err)
	}
	if !strings.Contains(out.String(), "0 secret leaks") {
		t.Fatalf("unexpected scan-secrets output: %s", out.String())
	}

	for _, leak := range []struct {
		name string
		body string
	}{
		{"password", "bad line " + passCanary},
		{"token_suffix", "tok=" + strings.Repeat("c", 16)},
		{"backup_key", "key=" + bkpKeyCanary},
		{"master_key_hex", fmt.Sprintf("mk=%x", masterKey)},
		{"pem", "-----BEGIN PRIVATE KEY-----"},
	} {
		leakPath := filepath.Join(logsDir, "leak.log")
		if err := os.WriteFile(leakPath, []byte(leak.body+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := scanSecretsInLogs(logsDir, dataDir, secretsPath, bkpKeyCanary, 1, io.Discard); err == nil {
			t.Errorf("scanSecretsInLogs failed to detect %s leak", leak.name)
		}
		_ = os.Remove(leakPath)
	}
}
