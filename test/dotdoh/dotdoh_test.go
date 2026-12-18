package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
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

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/geoip"
)

func TestCertsAndMMDB(t *testing.T) {
	dir := t.TempDir()
	if err := generateCAAndLeaves(dir, []string{"dot.test", "proxy.test", "127.0.0.1", ""}); err != nil {
		t.Fatalf("generateCAAndLeaves: %v", err)
	}
	pool, err := loadCAPool(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatalf("loadCAPool: %v", err)
	}
	for _, tc := range []struct {
		file   string
		key    string
		serial int64
	}{
		{"cert.pem", "key.pem", serialV1},
		{"cert-v2.pem", "key-v2.pem", serialV2},
	} {
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, tc.file), filepath.Join(dir, tc.key))
		if err != nil {
			t.Fatalf("load %s: %v", tc.file, err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if leaf.SerialNumber.Cmp(big.NewInt(tc.serial)) != 0 {
			t.Errorf("%s serial = %s, want %d", tc.file, leaf.SerialNumber, tc.serial)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "dot.test", Roots: pool}); err != nil {
			t.Errorf("%s failed CA verification: %v", tc.file, err)
		}
	}

	mmdbPath := filepath.Join(dir, "geo.mmdb")
	if err := writeCountryMMDB(mmdbPath, "203.0.113.0/24=BR,2001:db8:1::/48=DE"); err != nil {
		t.Fatalf("writeCountryMMDB: %v", err)
	}
	db, err := geoip.Open(mmdbPath)
	if err != nil {
		t.Fatalf("geoip.Open: %v", err)
	}
	if cc, ok := db.Country(netip.MustParseAddr("203.0.113.77")); !ok || cc != "BR" {
		t.Errorf("Country(203.0.113.77) = (%q, %v), want (BR, true)", cc, ok)
	}
	if cc, ok := db.Country(netip.MustParseAddr("2001:db8:1::5")); !ok || cc != "DE" {
		t.Errorf("Country(2001:db8:1::5) = (%q, %v), want (DE, true)", cc, ok)
	}
	if err := writeCountryMMDB(mmdbPath, "invalid"); err == nil {
		t.Error("expected error for invalid MMDB spec")
	}
	if err := writeCountryMMDB(mmdbPath, "10.0.0.1/32=TOOLONG"); err == nil {
		t.Error("expected error for invalid country code")
	}
}

func TestTLSReverseProxy(t *testing.T) {
	if _, err := parseProxyRoutes(""); err == nil {
		t.Error("expected error for empty routes")
	}
	if _, err := parseProxyRoutes(":8443=not-an-ip"); err == nil {
		t.Error("expected error for invalid IP")
	}

	dir := t.TempDir()
	if err := generateCAAndLeaves(dir, []string{"127.0.0.1", "localhost"}); err != nil {
		t.Fatal(err)
	}
	caPool, err := loadCAPool(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}

	var gotProto, gotXFF string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProto = r.Header.Get("X-Forwarded-Proto")
		gotXFF = r.Header.Get("X-Forwarded-For")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	// Pick a free TCP port for the proxy.
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(t.Context())
	var proxyOut bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- runTLSProxy(ctx, filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), upstream.URL, addr+"=198.51.100.50", &proxyOut)
	}()

	cli := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: caPool},
		},
	}
	deadline := time.Now().Add(5 * time.Second)
	var reqErr error
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/dns-query", nil)
		resp, err := cli.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			reqErr = nil
			break
		}
		reqErr = err
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runTLSProxy: %v", err)
	}
	if reqErr != nil {
		t.Fatalf("proxy request failed: %v", reqErr)
	}
	if gotProto != "https" || gotXFF != "198.51.100.50" {
		t.Errorf("forwarded headers = (%q, %q), want (https, 198.51.100.50)", gotProto, gotXFF)
	}
}

func TestParsersMetricsAndQueryLog(t *testing.T) {
	digOut := `
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12345
;; flags: qr aa rd; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; ANSWER SECTION:
www.dotdoh.test.	300	IN	A	192.0.2.1
www.dotdoh.test.	300	IN	RRSIG	A 13 3 300 20261220000000 20261210000000 12345 dotdoh.test. AAAA
`
	res := parseDigOrKdig(digOut, "A")
	if res.RCode != "NOERROR" || !res.AA || !res.HasRRSIG || len(res.Answers) != 1 || res.Answers[0] != "192.0.2.1" {
		t.Errorf("parseDigOrKdig(dig) = %+v", res)
	}

	kdigRef := `
;; ->>HEADER<<- opcode: QUERY; status: REFUSED; id: 54321
;; Flags: qr rd; QUERY: 1; ANSWER: 0; AUTHORITY: 0; ADDITIONAL: 0
`
	ref := parseDigOrKdig(kdigRef, "A")
	if ref.RCode != "REFUSED" || ref.AA || len(ref.Answers) != 0 {
		t.Errorf("parseDigOrKdig(kdig REFUSED) = %+v", ref)
	}

	for _, tool := range []string{"dig", "kdig"} {
		for _, mode := range []string{"udp", "tcp", "dot", "doh-post", "doh-get"} {
			args := buildToolArgs(tool, mode, "dot.test", 2853, "dot.test", "/ca.pem", "www.dotdoh.test.", "A", true)
			if len(args) < 5 {
				t.Errorf("buildToolArgs(%s, %s) too short: %v", tool, mode, args)
			}
		}
	}

	metricsText := `
udns_dns_answers_total{transport="udp",type="A",rcode="NOERROR"} 4
udns_dns_answers_total{transport="tcp",type="A",rcode="NOERROR"} 2
udns_dns_answers_total{transport="dot",type="A",rcode="NOERROR"} 5
udns_dns_answers_total{transport="doh",type="A",rcode="NOERROR"} 6
udns_dns_answer_seconds_count{transport="udp"} 4
udns_dns_answer_seconds_count{transport="tcp"} 2
udns_dns_answer_seconds_count{transport="dot"} 5
udns_dns_answer_seconds_count{transport="doh"} 6
`
	ms := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, metricsText)
	}))
	defer ms.Close()
	var out bytes.Buffer
	if err := checkMetrics(t.Context(), ms.URL, &out); err != nil {
		t.Fatalf("checkMetrics: %v", err)
	}

	dir := t.TempDir()
	ql := filepath.Join(dir, "query.log")
	content := strings.Join([]string{
		`{"name":"www.dotdoh.test","transport":"udp","view":null}`,
		`{"name":"www.dotdoh.test","transport":"tcp","view":null}`,
		`{"name":"www.dotdoh.test","transport":"dot","view":null}`,
		`{"name":"www.dotdoh.test","transport":"doh","view":"net-corp"}`,
		`{"name":"www.dotdoh.test","transport":"doh","view":"geo-br"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(ql, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkQueryLogDotDoh(ql); err != nil {
		t.Fatalf("checkQueryLogDotDoh: %v", err)
	}
	if err := os.WriteFile(ql, []byte(`{"name":"www","transport":"udp","view":null}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkQueryLogDotDoh(ql); err == nil {
		t.Error("expected checkQueryLogDotDoh error when dot/doh/views missing")
	}
	if !containsAll("abc", "a", "c") || containsAll("abc", "z") {
		t.Error("containsAll mismatch")
	}
}

func makeFakeDNSReply(reqWire []byte, ip string, rc dns.RCode) []byte {
	var m dns.Message
	if err := m.Unpack(reqWire); err != nil || !m.HasQuestion {
		return nil
	}
	var buf [1024]byte
	var b dns.Builder
	b.Reset(buf[:], dns.Header{ID: m.Header.ID, Response: true, Authoritative: true, RCode: rc})
	_ = b.AddQuestion(m.Question)
	if rc == dns.RCodeNoError && ip != "" {
		set, _ := dns.ParseRRset(m.Question.Name, dns.TypeA, 300, []string{ip}, m.Question.Name)
		for r := range set.Records() {
			_ = b.AddRecord(dns.SectionAnswer, r)
		}
		sigData := make([]byte, 24)
		binary.BigEndian.PutUint16(sigData[0:2], uint16(dns.TypeA))
		sigData[2] = 13
		_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: m.Question.Name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, Data: sigData})
	}
	if m.HasEDNS {
		_ = b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: m.EDNS.DO})
	}
	out, _ := b.Finish()
	cp := make([]byte, len(out))
	copy(cp, out)
	return cp
}

func TestSetupCheckClientsCertRotationAndLimits(t *testing.T) {
	dir := t.TempDir()
	if err := generateCAAndLeaves(dir, []string{"127.0.0.1", "localhost", "dot.test", "proxy.test"}); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	cert1, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	cert2, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert-v2.pem"), filepath.Join(dir, "key-v2.pem"))
	if err != nil {
		t.Fatal(err)
	}
	var activeCert atomic.Pointer[tls.Certificate]
	activeCert.Store(&cert1)

	// Start UDP DNS responder.
	var lc net.ListenConfig
	udpPC, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpPC.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			if rep := makeFakeDNSReply(buf[:n], dotDohDefaultIP, dns.RCodeNoError); rep != nil {
				_, _ = udpPC.WriteTo(rep, from)
			}
		}
	}()

	// Start TLS DoT server with live GetCertificate switching + optional rate/connection limiting.
	var limitMode atomic.Bool
	var dotQueries, dotDropped, dotConns, dotRefused atomic.Int64
	dotRawLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dotTLSConf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"dot"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return activeCert.Load(), nil
		},
	}
	dotLn := tls.NewListener(dotRawLn, dotTLSConf)
	defer func() { _ = dotLn.Close() }()
	var dotWG sync.WaitGroup
	dotWG.Add(1)
	go func() {
		defer dotWG.Done()
		for {
			c, err := dotLn.Accept()
			if err != nil {
				return
			}
			if limitMode.Load() && dotConns.Load() >= 50 {
				dotRefused.Add(1)
				_ = c.Close()
				continue
			}
			dotConns.Add(1)
			go func(conn net.Conn) {
				defer func() {
					dotConns.Add(-1)
					_ = conn.Close()
				}()
				for {
					var lb [2]byte
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					req := make([]byte, binary.BigEndian.Uint16(lb[:]))
					if _, err := io.ReadFull(conn, req); err != nil {
						return
					}
					if limitMode.Load() && dotQueries.Add(1) > 5 {
						dotDropped.Add(1)
						continue
					}
					rep := makeFakeDNSReply(req, dotDohDefaultIP, dns.RCodeNoError)
					framed := make([]byte, 2+len(rep))
					binary.BigEndian.PutUint16(framed[:2], uint16(len(rep))) //nolint:gosec // G115: synthetic DNS reply < 1 KiB
					copy(framed[2:], rep)
					if _, err := conn.Write(framed); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	// Start HTTPS API + DoH server with live GetCertificate switching.
	var dohQueries atomic.Int64
	httpsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/dns-query":
			if limitMode.Load() && dohQueries.Add(1) > 5 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			var qWire []byte
			if r.Method == http.MethodGet {
				qWire, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
			} else {
				qWire, _ = io.ReadAll(r.Body)
			}
			rep := makeFakeDNSReply(qWire, dotDohDefaultIP, dns.RCodeNoError)
			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(rep)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "sess-admin", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && (r.URL.Path == "/api/v1/zones" || strings.HasSuffix(r.URL.Path, "/views")):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
			w.Header().Set("ETag", `"e1"`)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/query-log":
			_, _ = io.WriteString(w, `{"version":"q1"}`)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	httpsRawLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpsSrv := &http.Server{Handler: httpsHandler, ReadHeaderTimeout: 5 * time.Second}
	httpsTLSLn := tls.NewListener(httpsRawLn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return activeCert.Load(), nil
		},
	})
	go func() { _ = httpsSrv.Serve(httpsTLSLn) }()
	defer func() { _ = httpsSrv.Close() }()

	// Plain HTTP server refusing /dns-query with 403.
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer plainSrv.Close()

	// Metrics server reporting dotDropped and dotRefused.
	metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "udns_dns_limited_answers_total{action=\"dropped\"} %d\n", dotDropped.Load())
		_, _ = fmt.Fprintf(w, "udns_dns_tcp_connections_refused_total %d\n", dotRefused.Load())
	}))
	defer metricsSrv.Close()

	httpsAddr, ok := httpsRawLn.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected *net.TCPAddr for httpsRawLn")
	}
	plainAddr, ok := plainSrv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected *net.TCPAddr for plainSrv")
	}
	dotAddr, ok := dotRawLn.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected *net.TCPAddr for dotRawLn")
	}
	udpAddr, ok := udpPC.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("expected *net.UDPAddr for udpPC")
	}

	var out bytes.Buffer
	if err := setupDotDoh(t.Context(), fmt.Sprintf("https://127.0.0.1:%d", httpsAddr.Port), udpAddr.String(), caFile, "boot-1234", "perm-1234", &out); err != nil {
		t.Fatalf("setupDotDoh: %v", err)
	}

	// Mock externalExec for dig & kdig to exercise checkClients end-to-end.
	origExec := externalExec
	t.Cleanup(func() { externalExec = origExec })
	externalExec = func(_ context.Context, _ string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, unhostedQueryName) {
			return ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1\n", nil
		}
		ip := dotDohDefaultIP
		switch {
		case strings.Contains(joined, "-p 8443"):
			ip = dotDohNetCorpIP
		case strings.Contains(joined, "-p 8444"):
			ip = dotDohGeoBRIP
		}
		return fmt.Sprintf(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr aa; QUERY: 1, ANSWER: 2\n;; ANSWER SECTION:\nwww.dotdoh.test. 300 IN A %s\nwww.dotdoh.test. 300 IN RRSIG A 13 3 300 1 1 1 dotdoh.test. AA==\n", ip), nil
	}

	if err := checkClients(t.Context(), clientCheckOptions{
		serverHost:    "127.0.0.1",
		dnsPort:       udpAddr.Port,
		httpPort:      plainAddr.Port,
		httpsPort:     httpsAddr.Port,
		dotPort:       dotAddr.Port,
		proxyHost:     "127.0.0.1",
		proxyNetPort:  8443,
		proxyGeoPort:  8444,
		proxyDefPort:  8445,
		caFile:        caFile,
		serverTLSHost: "dot.test",
		proxyTLSHost:  "proxy.test",
	}, &out); err != nil {
		t.Fatalf("checkClients: %v", err)
	}

	// Live certificate rotation (serial 1001 -> 2002) with open persistent DoT + keep-alive DoH connections!
	readyFile := filepath.Join(dir, "ready")
	rotatedFile := filepath.Join(dir, "rotated")
	go func() {
		for range 100 {
			if _, err := os.Stat(readyFile); err == nil {
				activeCert.Store(&cert2)
				_ = os.WriteFile(rotatedFile, []byte("ok\n"), 0o600)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	if err := runCertRotation(t.Context(), dotAddr.String(), fmt.Sprintf("https://127.0.0.1:%d/dns-query", httpsAddr.Port),
		"dot.test", caFile, readyFile, rotatedFile, &out); err != nil {
		t.Fatalf("runCertRotation: %v", err)
	}

	// Rate-limit and connection-limit checks.
	limitMode.Store(true)
	if err := checkLimits(t.Context(), udpAddr.String(), dotAddr.String(),
		fmt.Sprintf("https://127.0.0.1:%d/dns-query", httpsAddr.Port), metricsSrv.URL, "dot.test", caFile, &out); err != nil {
		t.Fatalf("checkLimits: %v", err)
	}

	// Exercise CLI run() dispatcher.
	var stdout, stderr bytes.Buffer
	if err := run(t.Context(), nil, &stdout, &stderr); err == nil {
		t.Error("expected usage error with no args")
	}
	if err := run(t.Context(), []string{"unknown"}, &stdout, &stderr); err == nil {
		t.Error("expected error for unknown subcommand")
	}
	if err := run(t.Context(), []string{"certs", "-dir", filepath.Join(dir, "cli-certs"), "-hosts", "dot.test"}, &stdout, &stderr); err != nil {
		t.Fatalf("run certs: %v", err)
	}
	if err := run(t.Context(), []string{"mmdb", "-out", filepath.Join(dir, "cli.mmdb"), "-spec", "203.0.113.0/24=BR"}, &stdout, &stderr); err != nil {
		t.Fatalf("run mmdb: %v", err)
	}
	if err := run(t.Context(), []string{"setup", "-url", fmt.Sprintf("https://127.0.0.1:%d", httpsAddr.Port), "-dns", udpAddr.String(), "-ca", caFile, "-boot-pass", "boot-1234", "-perm-pass", "perm-1234"}, &stdout, &stderr); err != nil {
		t.Fatalf("run setup: %v", err)
	}
	qlPath := filepath.Join(dir, "cli-ql.log")
	qlBody := strings.Join([]string{
		`{"name":"www","transport":"udp","view":null}`,
		`{"name":"www","transport":"tcp","view":null}`,
		`{"name":"www","transport":"dot","view":null}`,
		`{"name":"www","transport":"doh","view":"net-corp"}`,
		`{"name":"www","transport":"doh","view":"geo-br"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(qlPath, []byte(qlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"check-qlog", "-file", qlPath}, &stdout, &stderr); err != nil {
		t.Fatalf("run check-qlog: %v", err)
	}
	for _, sub := range []string{"proxy", "check-clients", "cert-rotate", "check-metrics", "check-limits"} {
		if err := run(t.Context(), []string{sub, "-bad-flag"}, &stdout, &stderr); err == nil {
			t.Errorf("expected flag parse error for %s", sub)
		}
	}
}
