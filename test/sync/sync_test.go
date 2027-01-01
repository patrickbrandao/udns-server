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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
	usync "github.com/patrickbrandao/udns-server/internal/sync"
)

func TestChaosProxyLatencyAndPartition(t *testing.T) {
	if _, err := parseProxyRoutes(""); err == nil {
		t.Fatal("expected error for empty routes")
	}
	if _, err := parseProxyRoutes("badroute"); err == nil {
		t.Fatal("expected error for malformed route")
	}
	if _, err := parseProxyRoutes("noport=127.0.0.1:1"); err == nil {
		t.Fatal("expected error for missing port in route")
	}

	// Start an echo TCP backend.
	var lc net.ListenConfig
	echoLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Allocate a free port for the proxy route.
	tmpLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(tmpLn.Addr().String())
	_ = tmpLn.Close()

	ctrlTmp, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctrlAddr := ctrlTmp.Addr().String()
	_ = ctrlTmp.Close()

	routes, err := parseProxyRoutes("ns1:" + port + "=" + echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- serveProxy(ctx, ctrlAddr, routes, 25*time.Millisecond, io.Discard)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serveProxy: %v", err)
		}
	}()

	pc := newProxyController("http://" + ctrlAddr)
	doGet := func(u string) (*http.Response, error) {
		req, rErr := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
		if rErr != nil {
			return nil, rErr
		}
		return pc.http.Do(req)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := doGet("http://" + ctrlAddr + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Register 127.0.0.1 as ns2 and measure round-trip with 35 ms one-way latency (>= 60 ms RTT).
	if err := pc.post(t.Context(), "/control/nodes", map[string]any{"nodes": map[string]string{"127.0.0.1": "ns2"}}); err != nil {
		t.Fatalf("set nodes: %v", err)
	}
	if err := pc.setLatency(t.Context(), 35); err != nil {
		t.Fatalf("set latency: %v", err)
	}

	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t0 := time.Now()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	rtt := time.Since(t0)
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", buf)
	}
	if rtt < 50*time.Millisecond {
		t.Fatalf("expected RTT >= 50ms with 35ms one-way delay, got %s", rtt)
	}

	// Partition ns1 and ns2: existing connection must be dropped and new connections refused.
	if err := pc.setPartition(t.Context(), [][]string{{"ns1"}, {"ns2"}}); err != nil {
		t.Fatalf("set partition: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected active connection to be dropped by partition")
	}
	_ = conn.Close()

	// New connection during partition must be closed immediately.
	c2, err := d.DialContext(t.Context(), "tcp", "127.0.0.1:"+port)
	if err == nil {
		_ = c2.SetReadDeadline(time.Now().Add(time.Second))
		if _, rErr := c2.Read(buf); rErr == nil {
			t.Fatal("expected new connection during partition to fail")
		}
		_ = c2.Close()
	}

	// Heal and verify traffic flows again.
	if err := pc.heal(t.Context()); err != nil {
		t.Fatalf("heal: %v", err)
	}
	if err := pc.setLatency(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	c3, err := d.DialContext(t.Context(), "tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("dial after heal: %v", err)
	}
	defer func() { _ = c3.Close() }()
	if _, err := c3.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c3, buf[:2]); err != nil || string(buf[:2]) != "ok" {
		t.Fatalf("post-heal echo failed: err=%v buf=%q", err, buf[:2])
	}

	// Verify /control/stats and method-not-allowed errors.
	resp, err := doGet("http://" + ctrlAddr + "/control/stats")
	if err != nil {
		t.Fatal(err)
	}
	var st proxyStats
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if st.DroppedConns < 1 {
		t.Fatalf("expected DroppedConns >= 1, got %+v", st)
	}
	for _, ep := range []string{"/control/latency", "/control/nodes", "/control/partition", "/control/heal"} {
		r2, err := doGet("http://" + ctrlAddr + ep)
		if err != nil {
			t.Fatal(err)
		}
		_ = r2.Body.Close()
		if r2.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s status = %d, want 405", ep, r2.StatusCode)
		}
	}
}

func TestWireSecurityAndVersionCompatAgainstInProcessEngine(t *testing.T) {
	ctx := t.Context()
	secret := strings.Repeat("a", 64)

	st1, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st1.Close() }()

	eng1, err := usync.New(usync.Options{
		Store:       st1,
		ServerName:  "ns1.unit.test",
		Software:    "0.0.4-unit",
		Listen:      "127.0.0.1:0",
		NewGroup:    true,
		GroupSecret: []byte(secret),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng1.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng1.Stop(ctx) }()

	// Create a zone in st1 and record a removed server so security scenario can test server_removed.
	zName, _ := dns.ParseName("compat.sync.test")
	soaR, _ := dns.ParseData(dns.TypeSOA, "ns1.sync.test. hostmaster.sync.test. 0 3600 600 86400 300", zName)
	nsR, _ := dns.ParseData(dns.TypeNS, "ns1.sync.test.", zName)
	soaSet, _ := dns.NewRRset(zName, dns.TypeSOA, 3600, [][]byte{soaR})
	nsSet, _ := dns.NewRRset(zName, dns.TypeNS, 3600, [][]byte{nsR})
	removedID := store.ServerID(0xdeadbeef00000001)
	if _, err := st1.Commit(ctx, store.Edit{
		Author: "unit",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.Key{Kind: store.KindZone, Zone: zName}, Value: store.Value{Data: []byte(`{"name":"compat.sync.test"}`)}},
			{Key: store.Key{Kind: store.KindRRset, Zone: zName, Name: zName, Type: dns.TypeSOA}, Value: store.Value{RRset: &soaSet}},
			{Key: store.Key{Kind: store.KindRRset, Zone: zName, Name: zName, Type: dns.TypeNS}, Value: store.Value{RRset: &nsSet}},
			{Key: store.Key{Kind: store.KindServer, ID: removedID.String()}, Value: store.Value{Data: []byte(`{"name":"removed","addresses":[],"software":"0.0.4"}`)}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	srvItem, err := st1.Item(ctx, store.Key{Kind: store.KindServer, ID: removedID.String()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st1.Commit(ctx, store.Edit{
		Author: "unit",
		Source: store.SourceAPI,
		Items:  []store.EditItem{{Key: srvItem.Key, Base: srvItem.Version}}, // delete -> tombstone
	}); err != nil {
		t.Fatal(err)
	}

	// Mock HTTPS API + Metrics + DNS backing eng1 so we can exercise runSecurityD0012Scenario
	// and runVersionCompatScenario without Docker.
	var (
		mu       sync.Mutex
		dnsReady atomic.Bool
	)
	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/status":
			st := eng1.Status()
			warns := make([]apiWarning, 0, len(st.Warnings))
			for _, ww := range st.Warnings {
				warns = append(warns, apiWarning{Code: ww.Code, Detail: ww.Detail})
			}
			writeProxyJSON(w, apiStatus{
				State:          "synchronized",
				PeersTotal:     1,
				PeersConnected: 1,
				PendingBatches: 0,
				Warnings:       warns,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones/compat.sync.test/keys":
			_, _ = st1.Commit(ctx, store.Edit{
				Author: "unit",
				Source: store.SourceAPI,
				Items: []store.EditItem{{
					Key:   store.Key{Kind: store.KindManagedKey, Zone: zName, ID: "sync-v5-pqc"},
					Value: store.Value{Data: []byte(`{"algorithm":"ml-dsa-65","current_version":1}`)},
				}},
			})
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/zones/compat.sync.test/keys/sync-v5-pqc":
			if _, gErr := st1.Item(ctx, store.Key{Kind: store.KindManagedKey, Zone: zName, ID: "sync-v5-pqc"}); gErr != nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/from-curr/TXT"):
			fn, _ := dns.ParseName("from-curr.compat.sync.test")
			rd, _ := dns.ParseData(dns.TypeTXT, `"hello-prev"`, zName)
			rs, _ := dns.NewRRset(fn, dns.TypeTXT, 60, [][]byte{rd})
			_, _ = st1.Commit(ctx, store.Edit{
				Author: "unit",
				Source: store.SourceAPI,
				Items:  []store.EditItem{{Key: store.Key{Kind: store.KindRRset, Zone: zName, Name: fn, Type: dns.TypeTXT}, Value: store.Value{RRset: &rs}}},
			})
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers":
			items, _ := st1.Items(ctx, store.Query{Kind: store.KindServer})
			var out []apiServer
			for _, it := range items {
				out = append(out, apiServer{ID: it.Key.ID, Version: it.Version.String()})
			}
			writeProxyJSON(w, struct {
				Items []apiServer `json:"items"`
			}{Items: out})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/servers/"):
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/readyz":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/metrics":
			stats := eng1.Stats()
			_, _ = fmt.Fprintf(w, "udns_sync_auth_failures_total %d\nudns_sync_slow_peer_drops_total %d\n",
				stats.AuthFailures, stats.SlowPeerDrops)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer apiSrv.Close()

	// Mock UDP DNS server serving TXT records from st1.
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dns.Message
			if err := q.Unpack(buf[:n]); err != nil {
				continue
			}
			var respBuf [4096]byte
			var b dns.Builder
			b.Reset(respBuf[:], dns.Header{ID: q.Header.ID, Response: true, Authoritative: true})
			_ = b.AddQuestion(q.Question)
			mu.Lock()
			it, iErr := st1.Item(context.Background(), store.Key{Kind: store.KindRRset, Zone: zName, Name: q.Question.Name.Lower(), Type: q.Question.Type})
			mu.Unlock()
			if iErr == nil && it.Value.RRset != nil {
				dnsReady.Store(true)
				for rec := range it.Value.RRset.Records() {
					_ = b.AddRecord(dns.SectionAnswer, rec)
				}
			}
			out, _ := b.Finish()
			_, _ = pc.WriteTo(out, addr)
		}
	}()

	node := nodeConfig{
		Name:       "ns1",
		HTTPSURL:   apiSrv.URL,
		DNSAddr:    pc.LocalAddr().String(),
		SyncAddr:   eng1.Addr(),
		MetricsURL: apiSrv.URL,
	}
	r := newRunner(runConfig{
		Nodes:       []nodeConfig{node, node},
		GroupSecret: secret,
	}, io.Discard)

	// Exercise version compatibility (bidirectional PreviousProtocolVersion <-> ProtocolVersion + v99 incompatible refusal).
	if err := r.runVersionCompatScenario(ctx, "tok"); err != nil {
		t.Fatalf("runVersionCompatScenario: %v", err)
	}

	// Exercise D-0012 channel security suite against real in-process Engine.
	r.nodes = []nodeConfig{node}
	if err := r.runSecurityD0012Scenario(ctx, "tok", removedID.String()); err != nil {
		t.Fatalf("runSecurityD0012Scenario: %v", err)
	}

	// Exercise connectStalledPeer against eng1.
	gid, err := discoverGroupID(ctx, eng1.Addr(), []byte(secret))
	if err != nil {
		t.Fatalf("discoverGroupID: %v", err)
	}
	stalled, err := connectStalledPeer(ctx, eng1.Addr(), []byte(secret), gid, store.ServerID(0x51a1100000000001).String())
	if err != nil {
		t.Fatalf("connectStalledPeer: %v", err)
	}
	_ = stalled.Close()
}

func TestHelpersClientMetricsAndCLI(t *testing.T) {
	// Test cert generation & CLI dispatch.
	certDir := filepath.Join(t.TempDir(), "certs")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"cert", "-dir", certDir, "-hosts", "ns1,127.0.0.1"}, &out); err != nil {
		t.Fatalf("cert: %v", err)
	}
	for _, f := range []string{"cert.pem", "key.pem"} {
		if _, err := os.Stat(filepath.Join(certDir, f)); err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
	}
	if err := runMain(t.Context(), nil, &out); err == nil {
		t.Fatal("expected usage error")
	}
	if err := runMain(t.Context(), []string{"bogus"}, &out); err == nil {
		t.Fatal("expected unknown subcommand error")
	}
	if err := runMain(t.Context(), []string{"cert"}, &out); err == nil {
		t.Fatal("expected error for missing -dir")
	}
	if err := runMain(t.Context(), []string{"run"}, &out); err == nil {
		t.Fatal("expected error for missing -config")
	}

	// Test writeRotationConfig and firstLine.
	rotDir := t.TempDir()
	if err := writeRotationConfig(rotDir, strings.Repeat("a", 64), strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	rawCfg, err := os.ReadFile(filepath.Join(rotDir, "config.yaml"))
	if err != nil || !strings.Contains(string(rawCfg), "group_secret_previous") {
		t.Fatalf("unexpected rotation config: %q err=%v", rawCfg, err)
	}
	if got := firstLine("127.0.0.1:1234\n[::1]:1234\n"); got != "127.0.0.1:1234" {
		t.Fatalf("firstLine = %q", got)
	}

	// Test latency summarization and metric parsing.
	sum := summarizeLatencies([]time.Duration{
		10 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond, 1500 * time.Millisecond,
	}, time.Second)
	if sum.Count != 5 || sum.P50 != 100*time.Millisecond || sum.Max != 1500*time.Millisecond || sum.PctLE != 80.0 {
		t.Fatalf("unexpected latency summary: %+v", sum)
	}
	if empty := summarizeLatencies(nil, time.Second); empty.Count != 0 {
		t.Fatalf("unexpected empty summary: %+v", empty)
	}
	if v := parseMetricValue("# comment\nudns_sync_snapshots_received_total 3\n", "udns_sync_snapshots_received_total"); v != 3 {
		t.Fatalf("parseMetricValue = %v, want 3", v)
	}

	// Test apiClient methods against httptest.NewTLSServer.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "c1", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			_, _ = io.WriteString(w, `{"must_change_password":true}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"secret":"tok1"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/"):
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/batches"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrsets"):
			_, _ = io.WriteString(w, `{"items":[{"name":"@","type":"SOA","ttl":3600,"records":["ns1."],"active":true,"version":"v1"}],"next_cursor":null}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
			_, _ = io.WriteString(w, `{"state":"awaiting_ds","denial":"nsec3","version":"v1","keys":[{"key_tag":123,"state":"incoming","dnskey":"257 3 13 AA=="}]}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/enable"):
			_, _ = io.WriteString(w, `{"state":"awaiting_ds","denial":"nsec3","version":"v2","keys":[{"key_tag":123,"state":"incoming","dnskey":"257 3 13 AA=="}]}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/history"):
			_, _ = io.WriteString(w, `{"items":[{"batch":"b1","summary":"init"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/readyz":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	c := newAPIClient()
	cookie, err := c.signIn(t.Context(), srv.URL, "admin", "pass")
	if err != nil || cookie != "c1" {
		t.Fatalf("signIn: %v %q", err, cookie)
	}
	tok, err := c.createAdminToken(t.Context(), srv.URL, cookie, "t1")
	if err != nil || tok != "tok1" {
		t.Fatalf("createAdminToken: %v %q", err, tok)
	}
	if err := c.createZone(t.Context(), srv.URL, tok, "example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.putRRset(t.Context(), srv.URL, tok, "example.test", "a", "TXT", 60, []string{`"x"`}, "*"); err != nil {
		t.Fatal(err)
	}
	if err := c.createBatch(t.Context(), srv.URL, tok, "example.test", []batchChange{{Op: "put", Name: "b", Type: "TXT", TTL: 60, Records: []string{`"y"`}}}); err != nil {
		t.Fatal(err)
	}
	if rr, err := c.listAllRRsets(t.Context(), srv.URL, tok, "example.test"); err != nil || len(rr) != 1 {
		t.Fatalf("listAllRRsets: %v %+v", err, rr)
	}
	if ds, err := c.enableDNSSEC(t.Context(), srv.URL, tok, "example.test"); err != nil || len(ds.Keys) != 1 {
		t.Fatalf("enableDNSSEC: %v %+v", err, ds)
	}
	if h, err := c.listHistory(t.Context(), srv.URL, tok, "example.test"); err != nil || len(h) != 1 {
		t.Fatalf("listHistory: %v %+v", err, h)
	}
	if code, err := c.checkReadyz(t.Context(), srv.URL); err != nil || code != 200 {
		t.Fatalf("checkReadyz: %d %v", code, err)
	}
}

func TestScenariosWithInProcessMocks(t *testing.T) {
	ctx := t.Context()
	secret1 := strings.Repeat("a", 64)
	secret2 := strings.Repeat("b", 64)

	// Start an in-process sync.Engine using secret2 so secret-rotation can verify secret1 is rejected.
	stRot, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stRot.Close() }()
	engRot, err := usync.New(usync.Options{
		Store:       stRot,
		ServerName:  "rot1.unit.test",
		Software:    "0.0.4-unit",
		Listen:      "127.0.0.1:0",
		NewGroup:    true,
		GroupSecret: []byte(secret2),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := engRot.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = engRot.Stop(ctx) }()

	// Shared mock state for API + DNS.
	var (
		mu           sync.Mutex
		partitioned  bool
		slowDrops    int
		txtRecords   = map[string][]string{}
		cnameRecords = map[string]string{}
		rrsets       = map[string]apiRRset{}
		history      []apiHistoryEntry
	)
	for i := range 12 {
		history = append(history, apiHistoryEntry{Batch: fmt.Sprintf("batch-%02d", i), Summary: "edit"})
	}

	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "sess", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			_, _ = io.WriteString(w, `{"must_change_password":false}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"secret":"tok"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/zones/"), "/")
			if len(parts) == 4 {
				zone, rel, rrtype := parts[0], parts[2], parts[3]
				var body struct {
					TTL     uint32   `json:"ttl"`
					Records []string `json:"records"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				fqdn := rel + "." + zone + "."
				mu.Lock()
				switch rrtype {
				case "TXT":
					txtRecords[fqdn] = body.Records
				case "CNAME":
					if len(body.Records) > 0 {
						cnameRecords[fqdn] = body.Records[0]
					}
				}
				rrsets[fqdn+"|"+rrtype] = apiRRset{Name: rel, Type: rrtype, TTL: body.TTL, Records: body.Records, Active: true, Version: "v1"}
				mu.Unlock()
			}
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/batches"):
			mu.Lock()
			slowDrops = 1
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrsets"):
			mu.Lock()
			items := make([]apiRRset, 0, len(rrsets))
			for _, it := range rrsets {
				items = append(items, it)
			}
			mu.Unlock()
			writeProxyJSON(w, struct {
				Items      []apiRRset `json:"items"`
				NextCursor *string    `json:"next_cursor"`
			}{Items: items})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
			_, _ = io.WriteString(w, `{"state":"awaiting_ds","denial":"nsec3","version":"v1","keys":[{"key_tag":101,"state":"incoming","dnskey":"257 3 13 AA=="}]}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/enable"):
			_, _ = io.WriteString(w, `{"state":"awaiting_ds","denial":"nsec3","version":"v2","keys":[{"key_tag":101,"state":"incoming","dnskey":"257 3 13 AA=="}]}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/history"):
			writeProxyJSON(w, struct {
				Items []apiHistoryEntry `json:"items"`
			}{Items: history})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers":
			_, _ = io.WriteString(w, `{"items":[{"id":"ns6id","name":"ns6.sync.test","version":"v1"}]}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/servers/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/status":
			mu.Lock()
			part := partitioned
			mu.Unlock()
			st := apiStatus{State: "synchronized", PeersTotal: 5, PeersConnected: 5, PendingBatches: 0}
			if part {
				st.State = "partial"
				st.PeersConnected = 1
			}
			writeProxyJSON(w, st)
		case r.URL.Path == "/readyz":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/metrics":
			mu.Lock()
			sd := slowDrops
			mu.Unlock()
			_, _ = fmt.Fprintf(w, "udns_sync_snapshots_received_total 1\nudns_sync_slow_peer_drops_total %d\n", sd)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer apiSrv.Close()

	// Mock HTTP metrics server (since refreshNodeAfterRestart builds http:// for MetricsURL).
	metSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Lock()
		sd := slowDrops
		mu.Unlock()
		_, _ = fmt.Fprintf(w, "udns_sync_snapshots_received_total 1\nudns_sync_slow_peer_drops_total %d\n", sd)
	}))
	defer metSrv.Close()

	// Mock proxy control server.
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		switch r.URL.Path {
		case "/control/partition":
			partitioned = true
		case "/control/heal":
			partitioned = false
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer proxySrv.Close()

	// Mock UDP DNS server returning TXT/A + synthetic RRSIG.
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dns.Message
			if err := q.Unpack(buf[:n]); err != nil {
				continue
			}
			var outBuf [4096]byte
			var b dns.Builder
			b.Reset(outBuf[:], dns.Header{ID: q.Header.ID, Response: true, Authoritative: true})
			_ = b.AddQuestion(q.Question)
			qname := q.Question.Name.Lower().String()
			switch q.Question.Type {
			case dns.TypeTXT:
				mu.Lock()
				vals := append([]string(nil), txtRecords[qname]...)
				mu.Unlock()
				for _, v := range vals {
					rd, _ := dns.ParseData(dns.TypeTXT, v, q.Question.Name)
					_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: rd})
				}
			case dns.TypeCNAME:
				mu.Lock()
				target := cnameRecords[qname]
				mu.Unlock()
				if target != "" {
					rd, _ := dns.ParseData(dns.TypeCNAME, target, q.Question.Name)
					_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeCNAME, Class: dns.ClassIN, TTL: 60, Data: rd})
				}
			case dns.TypeA:
				mu.Lock()
				target := cnameRecords[qname]
				mu.Unlock()
				if target != "" {
					rd, _ := dns.ParseData(dns.TypeCNAME, target, q.Question.Name)
					_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeCNAME, Class: dns.ClassIN, TTL: 60, Data: rd})
				} else {
					rd, _ := dns.ParseData(dns.TypeA, "192.0.2.10", q.Question.Name)
					_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: rd})
				}
			}
			// Add a minimal synthetic RRSIG so DO=1 checks pass in mock.
			sigData := make([]byte, 20)
			sigData[1] = byte(q.Question.Type & 0xff)
			_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 60, Data: sigData})
			wire, _ := b.Finish()
			_, _ = pc.WriteTo(wire, addr)
		}
	}()

	httpsHost := strings.TrimPrefix(apiSrv.URL, "https://")
	metHost := strings.TrimPrefix(metSrv.URL, "http://")
	dnsAddr := pc.LocalAddr().String()

	mkNode := func(name, cfgDir string) nodeConfig {
		return nodeConfig{
			Name:       name,
			Container:  "c-" + name,
			HTTPSURL:   apiSrv.URL,
			DNSAddr:    dnsAddr,
			SyncAddr:   engRot.Addr(),
			MetricsURL: metSrv.URL,
			ConfigDir:  cfgDir,
		}
	}

	nodes := []nodeConfig{
		mkNode("ns1", ""), mkNode("ns2", ""), mkNode("ns3", ""), mkNode("ns4", ""), mkNode("ns5", ""),
	}
	rotNodes := []nodeConfig{
		mkNode("rot1", t.TempDir()), mkNode("rot2", t.TempDir()), mkNode("rot3", t.TempDir()),
	}

	r := newRunner(runConfig{
		Nodes:       nodes,
		RotNodes:    rotNodes,
		NS6:         nodeConfig{Name: "ns6", Container: "c-ns6"},
		ProxyCtrl:   proxySrv.URL,
		AdminUser:   "admin",
		AdminPass:   "pass",
		GroupSecret: secret2,
		RotSecret1:  secret1,
		RotSecret2:  secret2,
	}, io.Discard)
	r.propRounds = 2
	r.slowBatches = 4
	r.rotDelay = 10 * time.Millisecond
	r.dockerFn = func(_ context.Context, args ...string) (string, error) {
		if len(args) >= 3 && args[0] == "port" {
			switch args[2] {
			case "2443/tcp":
				return httpsHost, nil
			case "2053/udp":
				return dnsAddr, nil
			case "2054/tcp":
				return engRot.Addr(), nil
			case "2055/tcp":
				return metHost, nil
			}
		}
		if len(args) >= 1 && args[0] == "inspect" {
			return "127.0.0.1", nil
		}
		return "", nil
	}

	if err := r.runPropagationScenario(ctx, "sess", "tok"); err != nil {
		t.Fatalf("runPropagationScenario: %v", err)
	}
	ns6ID, err := r.runChaosAndSnapshotScenario(ctx, "tok")
	if err != nil || ns6ID != "ns6id" {
		t.Fatalf("runChaosAndSnapshotScenario: id=%q err=%v", ns6ID, err)
	}
	if err := r.runSlowPeerScenario(ctx, "sess", "tok"); err != nil {
		t.Fatalf("runSlowPeerScenario: %v", err)
	}
	if err := r.runSecretRotationScenario(ctx); err != nil {
		t.Fatalf("runSecretRotationScenario: %v", err)
	}

	// Test CLI proxy & stall error/cancel paths and run config validation.
	if err := runMain(ctx, []string{"stall"}, io.Discard); err == nil {
		t.Fatal("expected error for missing stall flags")
	}
	stallCtx, stallCancel := context.WithTimeout(ctx, 5*time.Second)
	defer stallCancel()
	stallOut := cancelOnWrite{cancel: stallCancel}
	if err := runMain(stallCtx, []string{"stall", "-target", engRot.Addr(), "-secret", secret2}, stallOut); err != nil {
		t.Fatalf("cmdStall: %v", err)
	}
	badCfg := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badCfg, []byte(`{"nodes":[]}`), 0o600)
	if err := runMain(ctx, []string{"run", "-config", badCfg}, io.Discard); err == nil {
		t.Fatal("expected error for < 5 nodes")
	}
	if err := runMain(ctx, []string{"proxy", "-routes", ""}, io.Discard); err == nil {
		t.Fatal("expected error for empty proxy routes")
	}
}

type cancelOnWrite struct {
	cancel context.CancelFunc
}

func (w cancelOnWrite) Write(p []byte) (int, error) {
	if w.cancel != nil {
		w.cancel()
	}
	return len(p), nil
}

func TestVerifyExactConvergenceDetectsSecondDNSSECKeyDivergence(t *testing.T) {
	ctx := t.Context()

	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dns.Message
			if err := q.Unpack(buf[:n]); err != nil {
				continue
			}
			var outBuf [4096]byte
			var b dns.Builder
			b.Reset(outBuf[:], dns.Header{ID: q.Header.ID, Response: true, Authoritative: true})
			_ = b.AddQuestion(q.Question)
			rd, _ := dns.ParseData(dns.TypeA, "192.0.2.10", q.Question.Name)
			_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, Data: rd})
			sigData := make([]byte, 20)
			sigData[1] = byte(q.Question.Type & 0xff)
			_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 60, Data: sigData})
			wire, _ := b.Finish()
			_, _ = pc.WriteTo(wire, addr)
		}
	}()

	mkAPI := func(secondKeyTag int) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/rrsets"):
				_, _ = io.WriteString(w, `{"items":[],"next_cursor":null}`)
			case strings.HasSuffix(r.URL.Path, "/dnssec"):
				_, _ = fmt.Fprintf(w, `{"state":"active","denial":"nsec3","version":"v1","keys":[{"key_tag":101,"state":"active","dnskey":"257 3 13 AA=="},{"key_tag":%d,"state":"incoming","dnskey":"257 3 13 BB=="}]}`, secondKeyTag)
			case strings.HasSuffix(r.URL.Path, "/history"):
				items := make([]apiHistoryEntry, 10)
				for i := range items {
					items[i] = apiHistoryEntry{Batch: fmt.Sprintf("b-%02d", i)}
				}
				writeProxyJSON(w, struct {
					Items []apiHistoryEntry `json:"items"`
				}{Items: items})
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
	}

	srv1 := mkAPI(202)
	defer srv1.Close()
	srv2 := mkAPI(999) // Keys[0] matches (101), Keys[1] diverges (999 vs 202)
	defer srv2.Close()

	nodes := []nodeConfig{
		{Name: "ns1", HTTPSURL: srv1.URL, DNSAddr: pc.LocalAddr().String()},
		{Name: "ns2", HTTPSURL: srv2.URL, DNSAddr: pc.LocalAddr().String()},
	}
	r := newRunner(runConfig{Nodes: nodes}, io.Discard)
	err = r.verifyExactConvergence(ctx, nodes, "tok", "chaos.sync.test")
	if err == nil || !strings.Contains(err.Error(), "DNSSEC divergence") {
		t.Fatalf("expected DNSSEC divergence error for differing Keys[1], got %v", err)
	}
}
