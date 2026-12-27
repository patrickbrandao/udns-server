package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/geoip"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	dnsserver "github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const anyDoTPort = "127.0.0.1:4"

// --- Minimal pure-Go MMDB v2 builder for integration tests ---

var testMMDBMetadataMarker = []byte{0xAB, 0xCD, 0xEF, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'}

type testMMDBNode struct {
	left, right uint32
}

type testMMDBEntry struct {
	prefix     netip.Prefix
	dataOffset uint32
}

const (
	testMMDBEmpty   = ^uint32(0)
	testMMDBDataBit = uint32(1) << 31
)

// writeTestMMDB writes a valid MaxMind DB v2 country database mapping each CIDR to an ISO country code.
func writeTestMMDB(t *testing.T, path string, mappings map[string]string) {
	t.Helper()
	var data []byte
	var entries []testMMDBEntry
	for cidr, cc := range mappings {
		off := uint32(len(data)) //nolint:gosec // G115: tiny test database
		// {"country": {"iso_code": "<cc>"}}
		inner := mmdbEncMap([][2][]byte{{mmdbEncString("iso_code"), mmdbEncString(cc)}})
		rec := mmdbEncMap([][2][]byte{{mmdbEncString("country"), inner}})
		data = append(data, rec...)
		entries = append(entries, testMMDBEntry{prefix: netip.MustParsePrefix(cidr), dataOffset: off})
	}

	nodes := []testMMDBNode{{left: testMMDBEmpty, right: testMMDBEmpty}}
	insert := func(bits []byte, bitLen int, dataOffset uint32) {
		nodeIdx := uint32(0)
		for i := range bitLen {
			bit := (bits[i/8] >> uint(7-(i%8))) & 1
			last := i == bitLen-1
			cur := nodes[nodeIdx].left
			if bit != 0 {
				cur = nodes[nodeIdx].right
			}
			if last {
				if bit == 0 {
					nodes[nodeIdx].left = testMMDBDataBit | dataOffset
				} else {
					nodes[nodeIdx].right = testMMDBDataBit | dataOffset
				}
				return
			}
			if cur == testMMDBEmpty || (cur&testMMDBDataBit) != 0 {
				nextIdx := uint32(len(nodes)) //nolint:gosec // G115: tiny test tree
				nodes = append(nodes, testMMDBNode{left: cur, right: cur})
				if bit == 0 {
					nodes[nodeIdx].left = nextIdx
				} else {
					nodes[nodeIdx].right = nextIdx
				}
				nodeIdx = nextIdx
				continue
			}
			nodeIdx = cur
		}
	}

	for _, e := range entries {
		addr := e.prefix.Addr()
		if addr.Is4() {
			var buf [16]byte
			a4 := addr.As4()
			copy(buf[12:], a4[:])
			insert(buf[:], 96+e.prefix.Bits(), e.dataOffset)
		} else {
			a6 := addr.As16()
			insert(a6[:], e.prefix.Bits(), e.dataOffset)
		}
	}

	nodeCount := uint32(len(nodes)) //nolint:gosec // G115: tiny test tree
	resolve := func(v uint32) uint32 {
		if v == testMMDBEmpty {
			return nodeCount
		}
		if (v & testMMDBDataBit) != 0 {
			return nodeCount + 16 + (v &^ testMMDBDataBit)
		}
		return v
	}

	var out []byte
	for _, n := range nodes {
		out = binary.BigEndian.AppendUint32(out, resolve(n.left))
		out = binary.BigEndian.AppendUint32(out, resolve(n.right))
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, data...)
	out = append(out, testMMDBMetadataMarker...)
	meta := mmdbEncMap([][2][]byte{
		{mmdbEncString("binary_format_major_version"), mmdbEncUint16(2)},
		{mmdbEncString("binary_format_minor_version"), mmdbEncUint16(0)},
		{mmdbEncString("node_count"), mmdbEncUint32(nodeCount)},
		{mmdbEncString("record_size"), mmdbEncUint16(32)},
		{mmdbEncString("ip_version"), mmdbEncUint16(6)},
		{mmdbEncString("database_type"), mmdbEncString("udns-Test-Country")},
		{mmdbEncString("build_epoch"), mmdbEncUint32(1700000000)},
	})
	out = append(out, meta...)

	// Write atomically via temp file + rename so watchers never see a half-written file.
	tmp := path + ".tmp"
	must(t, os.WriteFile(tmp, out, 0o600))
	must(t, os.Rename(tmp, path))
}

func mmdbEncHeader(typ byte, size uint32) []byte {
	var out []byte
	var sizeField byte
	var extra []byte
	switch {
	case size < 29:
		sizeField = byte(size)
	case size < 285:
		sizeField = 29
		extra = []byte{byte(size - 29)}
	default:
		sizeField = 30
		v := size - 285
		extra = []byte{byte((v >> 8) & 0xFF), byte(v & 0xFF)}
	}
	if typ >= 7 {
		out = append(out, sizeField, typ-7)
	} else {
		out = append(out, (typ<<5)|sizeField)
	}
	return append(out, extra...)
}

func mmdbEncString(s string) []byte {
	return append(mmdbEncHeader(2, uint32(len(s))), s...) //nolint:gosec // G115: test string
}

func mmdbEncUint16(v uint16) []byte {
	if v == 0 {
		return mmdbEncHeader(5, 0)
	}
	if v <= 0xFF {
		return append(mmdbEncHeader(5, 1), byte(v))
	}
	return append(mmdbEncHeader(5, 2), byte(v>>8), byte(v&0xFF))
}

func mmdbEncUint32(v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	i := 0
	for i < 4 && buf[i] == 0 {
		i++
	}
	return append(mmdbEncHeader(6, uint32(4-i)), buf[i:]...) //nolint:gosec // G115: 0..4
}

func mmdbEncMap(pairs [][2][]byte) []byte {
	out := mmdbEncHeader(7, uint32(len(pairs))) //nolint:gosec // G115: tiny map
	for _, p := range pairs {
		out = append(out, p[0]...)
		out = append(out, p[1]...)
	}
	return out
}

// --- DoT & DoH client helpers ---

func dialDoTConn(t *testing.T, addr string) *tls.Conn {
	t.Helper()
	d := tls.Dialer{
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"dot"},
			InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test certificate
		},
	}
	c, err := d.DialContext(t.Context(), "tcp", addr)
	must(t, err)
	tc, ok := c.(*tls.Conn)
	if !ok {
		t.Fatal("DoT dial did not return *tls.Conn")
	}
	t.Cleanup(func() { _ = tc.Close() })
	return tc
}

func askDoTOnConn(t *testing.T, conn *tls.Conn, name string) string {
	t.Helper()
	must(t, conn.SetDeadline(time.Now().Add(startTimeout)))
	q := query(t, 42, name, dns.TypeA)
	framed := append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...) //nolint:gosec // short query
	_, err := conn.Write(framed)
	must(t, err)
	var hdr [2]byte
	_, err = io.ReadFull(conn, hdr[:])
	must(t, err)
	resp := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	_, err = io.ReadFull(conn, resp)
	must(t, err)
	return describe(t, resp)
}

func askDoH(t *testing.T, client *http.Client, urlBase, method, name string, headers map[string]string) (int, string, []byte) {
	t.Helper()
	q := query(t, 77, name, dns.TypeA)
	var req *http.Request
	var err error
	if method == http.MethodGet {
		param := base64.RawURLEncoding.EncodeToString(q)
		req, err = http.NewRequestWithContext(t.Context(), http.MethodGet, urlBase+"/dns-query?dns="+param, http.NoBody)
		must(t, err)
		req.Header.Set("Accept", "application/dns-message")
	} else {
		req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, urlBase+"/dns-query", bytes.NewReader(q))
		must(t, err)
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	must(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	must(t, err)
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, "", body
	}
	return resp.StatusCode, describe(t, body), body
}

func wrapDoTListen(e *testEnv) {
	orig := e.sys.listenDNS
	e.sys.listenDNS = func(ctx context.Context, o dnsserver.Options) (*dnsserver.Listener, error) {
		if o.DoTAddress == anyDoTPort {
			o.DoTAddress = "127.0.0.1:0"
		}
		return orig(ctx, o)
	}
}

func hasWarningCode(warnings []any, code string) bool {
	for _, w := range warnings {
		if m, ok := w.(map[string]any); ok && m["code"] == code {
			return true
		}
	}
	return false
}

func hasCLIWarningCode(warnings []cliWarning, code string) bool {
	for _, w := range warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func waitMetrics(t *testing.T, url, desc string, check func(body string) bool) {
	t.Helper()
	var lastCode int
	var lastBody string
	var lastErr error
	deadline := time.Now().Add(startTimeout)
	for time.Now().Before(deadline) {
		code, body, err := httpGet(t, url)
		lastCode, lastBody, lastErr = code, body, err
		if err == nil && code == http.StatusOK && check(body) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s (status=%d err=%v)\nlast /metrics:\n%s", desc, lastCode, lastErr, lastBody)
}

func insecureHTTPSClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: self-signed test cert
		},
	}
}

func runServeAsync(t *testing.T, e *testEnv, args ...string) (stop func() int) {
	t.Helper()
	var code int
	done := make(chan struct{})
	go func() {
		defer close(done)
		code = runServe(e.sys, args)
	}()
	stopped := false
	stop = func() int {
		if !stopped {
			stopped = true
			select {
			case <-done:
			default:
				e.trySignal(syscall.SIGTERM)
				<-done
			}
		}
		return code
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}

func adminLoginReady(t *testing.T, ac *apiClient) {
	t.Helper()
	if st := ac.signIn("alice", adminPassword, nil); st != http.StatusOK {
		t.Fatalf("admin sign in failed: %d", st)
	}
	if st, body := ac.do(http.MethodPut, "/me/password", map[string]string{
		"current_password": adminPassword,
		"new_password":     "staple battery horse",
	}, nil); st != http.StatusOK {
		t.Fatalf("change initial password: %d %v", st, body)
	}
}

func createTestZoneAPI(t *testing.T, ac *apiClient, name string) {
	t.Helper()
	payload := map[string]any{
		"names":       []string{name},
		"nameservers": []string{"ns1.example.net."},
		"contact":     "admin.example.net.",
	}
	if st, body := ac.do(http.MethodPost, "/zones", payload, nil); st != http.StatusCreated {
		t.Fatalf("create zone %s: %d %v", name, st, body)
	}
}

// TestF6F7ViewsGeoIPDoTDoHAndMetrics exercises the full serve integration of F6 (GeoIP watcher,
// views by network and country, query.log view/transport fields, SIGHUP reload and path swap,
// geoip_unavailable in API and CLI status) and F7 (DoT RFC 7858, DoH RFC 8484 direct and via
// trusted proxy, SIGHUP restart warnings for dot.listen/doh.enabled, and /metrics for all four
// transports).
func TestF6F7ViewsGeoIPDoTDoHAndMetrics(t *testing.T) {
	dir := shortDir(t)
	mmdb1 := filepath.Join(dir, "country1.mmdb")
	mmdb2 := filepath.Join(dir, "country2.mmdb")
	writeTestMMDB(t, mmdb1, map[string]string{
		"127.0.0.0/8":     "US",
		"203.0.113.0/24":  "BR",
		"198.51.100.0/24": "DE",
	})
	writeTestMMDB(t, mmdb2, map[string]string{
		"127.0.0.0/8":     "US",
		"198.51.100.0/24": "US",
	})

	certFile, keyFile := certificate(t, dir, time.Now().Add(2*time.Hour).Truncate(time.Second))
	cfgFile := filepath.Join(dir, "config.yaml")
	writeCfg := func(geoFile, dotAddr string, dohEnabled bool) {
		var b strings.Builder
		b.WriteString("server:\n  name: ns1.example.net\n")
		b.WriteString("data_dir: " + strconv.Quote(dir) + "\n")
		b.WriteString("dns:\n  listen: " + strconv.Quote("127.0.0.1:"+strconv.Itoa(freePort(t))) + "\n")
		b.WriteString("dot:\n  listen: " + strconv.Quote(dotAddr) + "\n")
		b.WriteString("doh:\n  enabled: " + strconv.FormatBool(dohEnabled) + "\n")
		b.WriteString("http:\n  listen: " + strconv.Quote(anyPort) + "\n  trusted_proxies:\n    - \"127.0.0.1/32\"\n")
		b.WriteString("https:\n  listen: " + strconv.Quote(anyOtherPort) + "\n  cert_file: " + strconv.Quote(certFile) + "\n  key_file: " + strconv.Quote(keyFile) + "\n")
		b.WriteString("geoip:\n  file: " + strconv.Quote(geoFile) + "\n")
		b.WriteString("sync:\n  new_group: true\n")
		b.WriteString("admin:\n  username: alice\n  password: " + strconv.Quote(adminPassword) + "\n")
		b.WriteString("log:\n  service: [stdout]\n  query: [file]\n")
		writeFile(t, cfgFile, b.String())
	}
	writeCfg(mmdb1, anyDoTPort, true)

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR": dir,
	})
	// Clear env overrides that would shadow config.yaml.
	delete(e.vars, "UDNS_DATA_DIR")
	delete(e.vars, "UDNS_SYNC_NEW_GROUP")
	delete(e.vars, "UDNS_HTTP_LISTEN")
	e.dnsAddress = "127.0.0.1:0"
	e.sys.geoipPollInterval = 25 * time.Millisecond
	wrapDoTListen(e)

	stopServe := runServeAsync(t, e, "--config", cfgFile)

	started := waitRecord(t, e.stdout.String, "started")
	dnsAddrStr, _ := started["dns"].(string)
	dotAddrStr, _ := started["dot"].(string)
	httpAddrStr, _ := started["http"].(string)
	httpsAddrStr, _ := started["https"].(string)
	metricsAddrStr, _ := started["metrics"].(string)
	if dnsAddrStr == "" || dotAddrStr == "" || httpAddrStr == "" || httpsAddrStr == "" || started["doh"] != true {
		t.Fatalf("unexpected started record: %v", started)
	}

	httpsClient := insecureHTTPSClient()
	httpClient := &http.Client{}
	ac := &apiClient{t: t, base: "https://" + httpsAddrStr, client: httpsClient}
	adminLoginReady(t, ac)

	// Create zone example.com with default www A record, plus network and country views.
	createTestZoneAPI(t, ac, "example.com")
	if st, body := ac.do(http.MethodPut, "/zones/example.com/rrsets/www/A", map[string]any{
		"ttl": 300, "records": []string{"192.0.2.1"},
	}, map[string]string{"If-None-Match": "*"}); st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("create default www: %d %v", st, body)
	}
	for _, v := range []map[string]any{
		{"name": "net-local", "priority": 10, "networks": []string{"10.20.0.0/16"}},
		{"name": "country-br", "priority": 20, "countries": []string{"BR"}},
		{"name": "country-us", "priority": 30, "countries": []string{"US"}},
	} {
		if st, body := ac.do(http.MethodPost, "/zones/example.com/views", v, nil); st != http.StatusCreated {
			t.Fatalf("create view %v: %d %v", v["name"], st, body)
		}
	}
	for view, ip := range map[string]string{
		"net-local":  "10.20.0.5",
		"country-br": "198.51.100.55",
		"country-us": "203.0.113.77",
	} {
		if st, body := ac.do(http.MethodPut, "/zones/example.com/rrsets/www/A?view="+view, map[string]any{
			"ttl": 300, "records": []string{ip},
		}, map[string]string{"If-None-Match": "*"}); st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("set www in view %s: %d %v", view, st, body)
		}
	}

	// Enable global query logging so query.log captures view and all 4 transports.
	_, qlState := ac.do(http.MethodGet, "/query-log", nil, nil)
	qlVer, _ := qlState["version"].(string)
	if st, body := ac.do(http.MethodPut, "/query-log", map[string]any{"enabled": true, "hours": 1},
		map[string]string{"If-Match": `"` + qlVer + `"`}); st != http.StatusOK {
		t.Fatalf("enable query log: %d %v", st, body)
	}

	// 1. UDP and TCP from 127.0.0.1 -> US -> country-us (203.0.113.77).
	dnsAP := netip.MustParseAddrPort(strings.Split(dnsAddrStr, ",")[0])
	if got := ask(t, "udp", dnsAP, "www.example.com"); got != "NOERROR 203.0.113.77" {
		t.Errorf("UDP www.example.com = %q, want NOERROR 203.0.113.77", got)
	}
	if got := ask(t, "tcp", dnsAP, "www.example.com"); got != "NOERROR 203.0.113.77" {
		t.Errorf("TCP www.example.com = %q, want NOERROR 203.0.113.77", got)
	}

	// 2. DoT RFC 7858 from 127.0.0.1 -> US -> country-us (203.0.113.77).
	dotConn := dialDoTConn(t, strings.Split(dotAddrStr, ",")[0])
	if proto := dotConn.ConnectionState().NegotiatedProtocol; proto != "dot" {
		t.Errorf("DoT ALPN = %q, want dot", proto)
	}
	if got := askDoTOnConn(t, dotConn, "www.example.com"); got != "NOERROR 203.0.113.77" {
		t.Errorf("DoT www.example.com = %q, want NOERROR 203.0.113.77", got)
	}

	// 3. DoH RFC 8484 GET and POST direct via HTTPS -> 127.0.0.1 -> country-us.
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		st, desc, body := askDoH(t, httpsClient, "https://"+httpsAddrStr, method, "www.example.com", nil)
		if st != http.StatusOK || desc != "NOERROR 203.0.113.77" {
			t.Errorf("DoH %s HTTPS = %d %q (%q), want 200 NOERROR 203.0.113.77", method, st, desc, string(body))
		}
	}

	// 4. DoH RFC 8484 via trusted proxy (HTTP + X-Forwarded-Proto: https + X-Forwarded-For) selects views.
	for _, tc := range []struct {
		name   string
		method string
		xff    string
		want   string
	}{
		{"network view", http.MethodPost, "10.20.1.9", "NOERROR 10.20.0.5"},
		{"BR country view via GET", http.MethodGet, "203.0.113.42", "NOERROR 198.51.100.55"},
		{"DE falls back to default", http.MethodPost, "198.51.100.9", "NOERROR 192.0.2.1"},
	} {
		st, desc, body := askDoH(t, httpClient, "http://"+httpAddrStr, tc.method, "www.example.com", map[string]string{
			"X-Forwarded-Proto": "https",
			"X-Forwarded-For":   tc.xff,
		})
		if st != http.StatusOK || desc != tc.want {
			t.Errorf("DoH proxy %s = %d %q (%q), want 200 %q", tc.name, st, desc, string(body), tc.want)
		}
	}

	// 5. Status in API and CLI (--json and text) reports GeoIP loaded and no geoip_unavailable warning.
	if st, body := ac.do(http.MethodGet, "/status", nil, nil); st != http.StatusOK {
		t.Fatalf("GET /status: %d %v", st, body)
	} else {
		g, _ := body["geoip"].(map[string]any)
		if g["configured"] != true || g["loaded"] != true || g["updated_at"] == nil {
			t.Errorf("API /status geoip = %v, want configured=true loaded=true updated_at!=nil", g)
		}
		warns, _ := body["warnings"].([]any)
		if hasWarningCode(warns, "geoip_unavailable") {
			t.Errorf("API /status unexpectedly emitted geoip_unavailable: %v", warns)
		}
	}

	runCLIStatus := func(asJSON bool) (int, string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		cliSys := newSystem(&out, &errBuf)
		cliSys.imageMarker = filepath.Join(dir, "no-marker")
		args := []string{"--config", cfgFile}
		if asJSON {
			args = append(args, "--json")
		}
		code := runStatus(cliSys, args)
		return code, out.String()
	}
	if code, out := runCLIStatus(true); code != exitOK {
		t.Fatalf("udns-server status --json exit=%d out=%q", code, out)
	} else {
		var stRes cliStatusResult
		must(t, json.Unmarshal([]byte(out), &stRes))
		if !stRes.GeoIP.Configured || !stRes.GeoIP.Loaded || stRes.GeoIP.UpdatedAt == nil {
			t.Errorf("CLI status --json geoip = %+v, want configured+loaded+updated_at", stRes.GeoIP)
		}
		if hasCLIWarningCode(stRes.Warnings, "geoip_unavailable") {
			t.Errorf("CLI status --json unexpectedly had geoip_unavailable: %+v", stRes.Warnings)
		}
	}
	if code, out := runCLIStatus(false); code != exitOK || !strings.Contains(out, "GeoIP: loaded") {
		t.Errorf("CLI status text exit=%d out=%q, want 'GeoIP: loaded'", code, out)
	}

	// 6. Live reload of the same MMDB file (198.51.100.0/24 changes from DE -> BR) via SIGHUP.
	writeTestMMDB(t, mmdb1, map[string]string{
		"127.0.0.0/8":     "US",
		"203.0.113.0/24":  "BR",
		"198.51.100.0/24": "BR",
	})
	e.signal(syscall.SIGHUP)
	waitUntil(t, startTimeout, "GeoIP reload in place", func() bool {
		st, desc, _ := askDoH(t, httpClient, "http://"+httpAddrStr, http.MethodPost, "www.example.com", map[string]string{
			"X-Forwarded-Proto": "https",
			"X-Forwarded-For":   "198.51.100.9",
		})
		return st == http.StatusOK && desc == "NOERROR 198.51.100.55"
	})

	// 7. Swap geoip.file to a different path via SIGHUP (198.51.100.0/24 -> US in mmdb2).
	writeCfg(mmdb2, anyDoTPort, true)
	e.signal(syscall.SIGHUP)
	waitUntil(t, startTimeout, "GeoIP path swap via SIGHUP", func() bool {
		st, desc, _ := askDoH(t, httpClient, "http://"+httpAddrStr, http.MethodPost, "www.example.com", map[string]string{
			"X-Forwarded-Proto": "https",
			"X-Forwarded-For":   "198.51.100.9",
		})
		return st == http.StatusOK && desc == "NOERROR 203.0.113.77"
	})
	if strings.Contains(e.stdout.String(), `"geoip.file"`) {
		t.Errorf("geoip.file must not appear as needing restart: %s", e.stdout.String())
	}

	// 8. SIGHUP changing dot.listen and doh.enabled emits restart warning naming both.
	writeCfg(mmdb2, "127.0.0.1:8853", false)
	e.signal(syscall.SIGHUP)
	waitUntil(t, startTimeout, "restart warning for dot.listen and doh.enabled", func() bool {
		for _, r := range records(t, e.stdout.String()) {
			if r["msg"] == "configuration changes need a restart to take effect" {
				settings, _ := r["settings"].(string)
				if strings.Contains(settings, "dot.listen") && strings.Contains(settings, "doh.enabled") && !strings.Contains(settings, "geoip.file") {
					return true
				}
			}
		}
		return false
	})

	// 9. Clearing geoip.file via SIGHUP unloads GeoIP and triggers geoip_unavailable in API & CLI.
	writeCfg("", anyDoTPort, true)
	e.signal(syscall.SIGHUP)
	waitUntil(t, startTimeout, "GeoIP unload via SIGHUP", func() bool {
		// 198.51.100.42 mapped to US (country-us -> 203.0.113.77) in mmdb2 and only falls back
		// to the default view (192.0.2.1) once SIGHUP unloads GeoIP.
		st, desc, _ := askDoH(t, httpClient, "http://"+httpAddrStr, http.MethodPost, "www.example.com", map[string]string{
			"X-Forwarded-Proto": "https",
			"X-Forwarded-For":   "198.51.100.42",
		})
		if st != http.StatusOK || desc != "NOERROR 192.0.2.1" {
			return false
		}
		st, body := ac.do(http.MethodGet, "/status", nil, nil)
		if st != http.StatusOK {
			return false
		}
		g, _ := body["geoip"].(map[string]any)
		warns, _ := body["warnings"].([]any)
		return g["configured"] == false && g["loaded"] == false && g["updated_at"] == nil && hasWarningCode(warns, "geoip_unavailable")
	})
	if st, body := ac.do(http.MethodGet, "/status", nil, nil); st != http.StatusOK {
		t.Fatalf("GET /status after unload: %d", st)
	} else {
		g, _ := body["geoip"].(map[string]any)
		if g["configured"] != false || g["loaded"] != false || g["updated_at"] != nil {
			t.Errorf("API /status geoip after unload = %v, want configured=false loaded=false updated_at=nil", g)
		}
		warns, _ := body["warnings"].([]any)
		if !hasWarningCode(warns, "geoip_unavailable") {
			t.Errorf("API /status missing geoip_unavailable after unload: %v", warns)
		}
	}
	if code, out := runCLIStatus(true); code != exitOK {
		t.Fatalf("CLI status --json after unload exit=%d", code)
	} else {
		var stRes cliStatusResult
		must(t, json.Unmarshal([]byte(out), &stRes))
		if stRes.GeoIP.Configured || stRes.GeoIP.Loaded || stRes.GeoIP.UpdatedAt != nil {
			t.Errorf("CLI status --json geoip after unload = %+v", stRes.GeoIP)
		}
		if !hasCLIWarningCode(stRes.Warnings, "geoip_unavailable") {
			t.Errorf("CLI status --json missing geoip_unavailable: %+v", stRes.Warnings)
		}
	}
	if code, out := runCLIStatus(false); code != exitOK || !strings.Contains(out, "GeoIP: not configured") || !strings.Contains(out, "geoip_unavailable:") {
		t.Errorf("CLI status text after unload exit=%d out=%q", code, out)
	}

	// 10. Scrape /metrics and verify all four transports (udp, tcp, dot, doh).
	wantAllTransports := []string{
		`udns_dns_answers_total{transport="udp",type="A",rcode="NOERROR"} `,
		`udns_dns_answers_total{transport="tcp",type="A",rcode="NOERROR"} `,
		`udns_dns_answers_total{transport="dot",type="A",rcode="NOERROR"} `,
		`udns_dns_answers_total{transport="doh",type="A",rcode="NOERROR"} `,
		`udns_dns_answer_seconds_count{transport="udp"} `,
		`udns_dns_answer_seconds_count{transport="tcp"} `,
		`udns_dns_answer_seconds_count{transport="dot"} `,
		`udns_dns_answer_seconds_count{transport="doh"} `,
	}
	positiveCounts := []*regexp.Regexp{
		regexp.MustCompile(`(?m)^udns_dns_answer_seconds_count\{transport="dot"\} [1-9]`),
		regexp.MustCompile(`(?m)^udns_dns_answer_seconds_count\{transport="doh"\} [1-9]`),
	}
	waitMetrics(t, "http://"+metricsAddrStr+"/metrics", "all four DNS transports in /metrics", func(metricsBody string) bool {
		for _, want := range wantAllTransports {
			if !strings.Contains(metricsBody, want) {
				return false
			}
		}
		for _, re := range positiveCounts {
			if !re.MatchString(metricsBody) {
				return false
			}
		}
		return true
	})

	// 11. Stop server cleanly (flushes query.log) and verify query.log contains view + transports.
	if exitCode := stopServe(); exitCode != exitOK {
		t.Fatalf("serve exit=%d stderr=%s", exitCode, e.stderr.String())
	}

	rawLog, err := os.ReadFile(filepath.Join(dir, "logs", "query.log"))
	must(t, err)
	seenTransports := map[string]bool{}
	seenViews := map[string]bool{}
	for line := range strings.SplitSeq(strings.TrimSpace(string(rawLog)), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		must(t, json.Unmarshal([]byte(line), &rec))
		if tr, ok := rec["transport"].(string); ok {
			seenTransports[tr] = true
		}
		if v, ok := rec["view"].(string); ok && v != "" {
			seenViews[v] = true
		}
	}
	for _, tr := range []string{"udp", "tcp", "dot", "doh"} {
		if !seenTransports[tr] {
			t.Errorf("query.log missing transport %q; seen=%v\nlog:\n%s", tr, seenTransports, string(rawLog))
		}
	}
	for _, v := range []string{"country-us", "net-local", "country-br"} {
		if !seenViews[v] {
			t.Errorf("query.log missing view %q; seen=%v\nlog:\n%s", v, seenViews, string(rawLog))
		}
	}
}

// TestF7DoTLiveCertRotationAndWithoutHTTPS verifies RFC 7858 DoT works when https.listen and
// dns.listen are empty, and that rotating the TLS certificate via SIGHUP keeps existing DoT
// connections alive while new DoT connections immediately receive the new certificate (specs/018:36).
func TestF7DoTLiveCertRotationAndWithoutHTTPS(t *testing.T) {
	dir := shortDir(t)
	seedZone(t, dir)

	certDir1 := filepath.Join(dir, "c1")
	certDir2 := filepath.Join(dir, "c2")
	must(t, os.MkdirAll(certDir1, 0o700))
	must(t, os.MkdirAll(certDir2, 0o700))
	exp1 := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	exp2 := time.Now().Add(4 * time.Hour).Truncate(time.Second)
	cert1, key1 := certificate(t, certDir1, exp1)
	cert2, key2 := certificate(t, certDir2, exp2)

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":        dir,
		"UDNS_DNS_LISTEN":      "",
		"UDNS_DOT_LISTEN":      anyDoTPort,
		"UDNS_HTTP_LISTEN":     "",
		"UDNS_HTTPS_LISTEN":    "",
		"UDNS_HTTPS_CERT_FILE": cert1,
		"UDNS_HTTPS_KEY_FILE":  key1,
		"UDNS_LOG_SERVICE":     "stdout",
	})
	wrapDoTListen(e)

	stopServe := runServeAsync(t, e)

	started := waitRecord(t, e.stdout.String, "started")
	dotAddr, _ := started["dot"].(string)
	metricsAddr, _ := started["metrics"].(string)
	if dotAddr == "" || started["https"] != "" || started["dns"] != "" {
		t.Fatalf("unexpected started record for DoT-only server: %v", started)
	}
	dotTarget := strings.Split(dotAddr, ",")[0]

	// Open persistent DoT connection before rotation.
	conn1 := dialDoTConn(t, dotTarget)
	state1 := conn1.ConnectionState()
	if state1.Version < tls.VersionTLS12 || state1.NegotiatedProtocol != "dot" {
		t.Fatalf("DoT TLS state: version=0x%x alpn=%q", state1.Version, state1.NegotiatedProtocol)
	}
	if serial := state1.PeerCertificates[0].SerialNumber.String(); serial != strconv.FormatInt(exp1.Unix(), 10) {
		t.Fatalf("initial DoT cert serial = %s, want %d", serial, exp1.Unix())
	}
	if got := askDoTOnConn(t, conn1, testHost); got != "NOERROR 192.0.2.1" {
		t.Fatalf("initial DoT query = %q, want NOERROR 192.0.2.1", got)
	}

	// Rotate certificate files via SIGHUP.
	e.vars["UDNS_HTTPS_CERT_FILE"] = cert2
	e.vars["UDNS_HTTPS_KEY_FILE"] = key2
	e.signal(syscall.SIGHUP)
	waitRecord(t, e.stdout.String, "the certificate of HTTPS changed")

	// Existing DoT connection MUST remain alive and answer another query.
	if got := askDoTOnConn(t, conn1, testHost); got != "NOERROR 192.0.2.1" {
		t.Fatalf("existing DoT connection failed after cert rotation: %q", got)
	}

	// New DoT connection MUST present the rotated certificate.
	conn2 := dialDoTConn(t, dotTarget)
	if serial := conn2.ConnectionState().PeerCertificates[0].SerialNumber.String(); serial != strconv.FormatInt(exp2.Unix(), 10) {
		t.Fatalf("new DoT cert serial = %s, want %d", serial, exp2.Unix())
	}
	if got := askDoTOnConn(t, conn2, testHost); got != "NOERROR 192.0.2.1" {
		t.Fatalf("new DoT connection query = %q, want NOERROR 192.0.2.1", got)
	}

	// Metrics reflect DoT and shared TLS certificate even with https.listen empty.
	// Wait for the DoT connection goroutine to finish recording the 3rd answer after writing bytes.
	wantDoTMetrics := []string{
		`udns_dns_answers_total{transport="dot",type="A",rcode="NOERROR"} 3`,
		`udns_dns_answer_seconds_count{transport="dot"} 3`,
		`udns_tls_cert_not_after_timestamp_seconds `,
		`udns_https_certificate_expiry_timestamp_seconds `,
	}
	waitMetrics(t, "http://"+metricsAddr+"/metrics", "DoT answers and TLS cert metrics", func(metricsBody string) bool {
		for _, want := range wantDoTMetrics {
			if !strings.Contains(metricsBody, want) {
				return false
			}
		}
		return true
	})

	if exitCode := stopServe(); exitCode != exitOK {
		t.Fatalf("serve exit=%d stderr=%s", exitCode, e.stderr.String())
	}

	// Also verify DoT-only startup fails with clear dot.listen attribution when cert files are missing.
	badEnv := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":        dir,
		"UDNS_DNS_LISTEN":      "",
		"UDNS_DOT_LISTEN":      anyDoTPort,
		"UDNS_HTTP_LISTEN":     "",
		"UDNS_HTTPS_LISTEN":    "",
		"UDNS_HTTPS_CERT_FILE": filepath.Join(dir, "missing.pem"),
		"UDNS_HTTPS_KEY_FILE":  filepath.Join(dir, "missing.key"),
		"UDNS_LOG_SERVICE":     "stdout",
	})
	if code := runServe(badEnv.sys, nil); code != exitFailure {
		t.Fatalf("expected failure with missing DoT cert, got exit=%d", code)
	}
	if !strings.Contains(badEnv.stderr.String(), "cannot start the DoT service: dot.listen: https.cert_file and https.key_file:") {
		t.Errorf("unexpected DoT startup error: %q", badEnv.stderr.String())
	}
}

// TestF7DoHPlainHTTPRefusalRateLimitAndOnlyDoH tests DoH-only operation (dns.listen and dot.listen
// empty), refusal of plain HTTP requests behind a proxy without X-Forwarded-Proto: https (403),
// and per-source DoH rate limiting counted in /metrics.
func TestF7DoHPlainHTTPRefusalRateLimitAndOnlyDoH(t *testing.T) {
	dir := shortDir(t)
	seedZone(t, dir)

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":               dir,
		"UDNS_DNS_LISTEN":             "",
		"UDNS_DOT_LISTEN":             "",
		"UDNS_HTTP_LISTEN":            anyPort,
		"UDNS_HTTPS_LISTEN":           "",
		"UDNS_DOH_ENABLED":            "true",
		"UDNS_TRUSTED_PROXIES":        "127.0.0.1/32",
		"UDNS_DNS_RATE_LIMIT":         "2",
		"UDNS_DNS_RATE_LIMIT_NETWORK": "5",
		"UDNS_LOG_SERVICE":            "stdout",
	})

	stopServe := runServeAsync(t, e)

	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)
	metricsAddr, _ := started["metrics"].(string)
	if httpAddr == "" || started["doh"] != true || started["dns"] != "" || started["dot"] != "" {
		t.Fatalf("unexpected started record for DoH-only server: %v", started)
	}

	client := &http.Client{}

	// Plain HTTP forwarded from a non-loopback client without X-Forwarded-Proto: https MUST be refused (403).
	st, _, _ := askDoH(t, client, "http://"+httpAddr, http.MethodPost, testHost, map[string]string{
		"X-Forwarded-For":   "198.51.100.77",
		"X-Forwarded-Proto": "http",
	})
	if st != http.StatusForbidden {
		t.Fatalf("DoH over plain HTTP from non-loopback = %d, want 403", st)
	}

	// Rate-limit DoH for an HTTPS-proxied non-loopback source: burst above rate_limit=2 triggers 429.
	var okCount, limitedCount int
	for range 12 {
		code, desc, _ := askDoH(t, client, "http://"+httpAddr, http.MethodPost, testHost, map[string]string{
			"X-Forwarded-For":   "203.0.113.88",
			"X-Forwarded-Proto": "https",
		})
		switch code {
		case http.StatusOK:
			if desc != "NOERROR 192.0.2.1" {
				t.Fatalf("unexpected DoH answer: %q", desc)
			}
			okCount++
		case http.StatusTooManyRequests:
			limitedCount++
		default:
			t.Fatalf("unexpected DoH status=%d", code)
		}
	}
	if okCount == 0 || limitedCount == 0 {
		t.Fatalf("expected both allowed and rate-limited DoH answers, got ok=%d limited=%d", okCount, limitedCount)
	}

	// Verify /metrics reports DoH answers, latency histogram, and rate-limited drops even when dns.listen is empty.
	droppedRe := regexp.MustCompile(`(?m)^udns_dns_limited_answers_total\{action="dropped"\} [1-9]`)
	dohCountRe := regexp.MustCompile(`(?m)^udns_dns_answer_seconds_count\{transport="doh"\} [1-9]`)
	waitMetrics(t, "http://"+metricsAddr+"/metrics", "DoH answers and rate-limit metrics", func(metricsBody string) bool {
		return strings.Contains(metricsBody, `udns_dns_answers_total{transport="doh",type="A",rcode="NOERROR"} `) &&
			droppedRe.MatchString(metricsBody) &&
			dohCountRe.MatchString(metricsBody)
	})

	if exitCode := stopServe(); exitCode != exitOK {
		t.Fatalf("serve exit=%d stderr=%s", exitCode, e.stderr.String())
	}
}

// TestF6GeoIPMissingAtStartupAndAutoRecovery verifies that a missing geoip.file never blocks
// startup (specs/017:26), produces geoip_unavailable without leaking paths when country views exist,
// and automatically recovers when the MMDB file appears on disk.
func TestF6GeoIPMissingAtStartupAndAutoRecovery(t *testing.T) {
	dir := shortDir(t)
	missingMMDB := filepath.Join(dir, "later-country.mmdb")

	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR":       dir,
		"UDNS_HTTP_LISTEN":    anyPort,
		"UDNS_HTTPS_LISTEN":   "",
		"UDNS_GEOIP_FILE":     missingMMDB,
		"UDNS_ADMIN_USERNAME": "alice",
		"UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_LOG_SERVICE":    "stdout",
	})
	e.sys.geoipPollInterval = 20 * time.Millisecond

	stopServe := runServeAsync(t, e)

	started := waitRecord(t, e.stdout.String, "started")
	httpAddr, _ := started["http"].(string)
	ac := &apiClient{t: t, base: "http://" + httpAddr, client: &http.Client{}}
	adminLoginReady(t, ac)
	createTestZoneAPI(t, ac, "example.com")
	if st, body := ac.do(http.MethodPost, "/zones/example.com/views", map[string]any{
		"name": "eu", "priority": 10, "countries": []string{"DE"},
	}, nil); st != http.StatusCreated {
		t.Fatalf("create country view: %d %v", st, body)
	}

	// API and CLI status report configured=true, loaded=false, geoip_unavailable without path leak.
	if st, body := ac.do(http.MethodGet, "/status", nil, nil); st != http.StatusOK {
		t.Fatalf("GET /status: %d", st)
	} else {
		g, _ := body["geoip"].(map[string]any)
		if g["configured"] != true || g["loaded"] != false || g["updated_at"] != nil {
			t.Errorf("API /status geoip = %v", g)
		}
		warns, _ := body["warnings"].([]any)
		if !hasWarningCode(warns, "geoip_unavailable") {
			t.Errorf("API /status missing geoip_unavailable: %v", warns)
		}
		raw, err := json.Marshal(warns)
		must(t, err)
		if strings.Contains(string(raw), missingMMDB) {
			t.Errorf("geoip_unavailable leaked filesystem path: %s", string(raw))
		}
	}

	cliCheck := func(asJSON bool) (int, string) {
		var out, errBuf bytes.Buffer
		cliSys := newSystem(&out, &errBuf)
		cliSys.imageMarker = filepath.Join(dir, "no-marker")
		cliSys.lookupEnv = e.sys.lookupEnv
		cliSys.environ = e.sys.environ
		args := []string{}
		if asJSON {
			args = append(args, "--json")
		}
		return runStatus(cliSys, args), out.String()
	}
	if code, out := cliCheck(false); code != exitOK || !strings.Contains(out, "GeoIP: unavailable") || !strings.Contains(out, "geoip_unavailable:") {
		t.Errorf("CLI status text exit=%d out=%q", code, out)
	}

	// Create valid MMDB at missingMMDB; background watcher must auto-load it without SIGHUP.
	writeTestMMDB(t, missingMMDB, map[string]string{"198.51.100.0/24": "DE"})
	waitUntil(t, startTimeout, "GeoIP watcher auto-recovery", func() bool {
		st, body := ac.do(http.MethodGet, "/status", nil, nil)
		if st != http.StatusOK {
			return false
		}
		g, _ := body["geoip"].(map[string]any)
		warns, _ := body["warnings"].([]any)
		return g["loaded"] == true && !hasWarningCode(warns, "geoip_unavailable")
	})

	if exitCode := stopServe(); exitCode != exitOK {
		t.Fatalf("serve exit=%d stderr=%s", exitCode, e.stderr.String())
	}
}

// TestGeoIPHolderUnit covers nil safety, in-place reload error preservation, path swapping,
// and clean shutdown of geoipHolder.
func TestGeoIPHolderUnit(t *testing.T) {
	var nilHolder *geoipHolder
	if cc, ok := nilHolder.Country(netip.MustParseAddr("203.0.113.1")); ok || cc != "" {
		t.Errorf("nil Country = (%q, %v)", cc, ok)
	}
	if st := nilHolder.Status(); st.Configured || st.Loaded {
		t.Errorf("nil Status = %+v", st)
	}
	nilHolder.Reload(t.Context(), "/ignored")
	if err := nilHolder.Stop(t.Context()); err != nil {
		t.Errorf("nil Stop = %v", err)
	}

	dir := t.TempDir()
	f1 := filepath.Join(dir, "one.mmdb")
	f2 := filepath.Join(dir, "two.mmdb")
	writeTestMMDB(t, f1, map[string]string{"203.0.113.0/24": "BR"})
	writeTestMMDB(t, f2, map[string]string{"203.0.113.0/24": "JP"})

	h := newGeoIPHolder(t.Context(), "", 10*time.Millisecond, nil)
	if st := h.Status(); st.Configured || st.Loaded {
		t.Fatalf("empty initial status = %+v", st)
	}
	// Reload with same empty path is a no-op.
	h.Reload(t.Context(), "")

	// Swap "" -> f1.
	h.Reload(t.Context(), f1)
	if cc, ok := h.Country(netip.MustParseAddr("203.0.113.5")); !ok || cc != "BR" {
		t.Fatalf("after swap to f1: (%q, %v), want (BR, true)", cc, ok)
	}

	// Corrupt f1 and reload in place: last valid database MUST be preserved.
	must(t, os.WriteFile(f1, []byte("not-an-mmdb"), 0o600))
	h.Reload(t.Context(), f1)
	if cc, ok := h.Country(netip.MustParseAddr("203.0.113.5")); !ok || cc != "BR" {
		t.Fatalf("corrupt in-place reload dropped valid DB: (%q, %v)", cc, ok)
	}
	if st := h.Status(); !st.Configured || !st.Loaded || st.Err == nil {
		t.Fatalf("status after corrupt reload = %+v, want configured=true loaded=true err!=nil", st)
	}

	// Swap f1 -> f2.
	h.Reload(t.Context(), f2)
	if cc, ok := h.Country(netip.MustParseAddr("203.0.113.5")); !ok || cc != "JP" {
		t.Fatalf("after swap to f2: (%q, %v), want (JP, true)", cc, ok)
	}

	// Stop cleanly, and verify subsequent Reload/Stop are safe no-ops.
	if err := h.Stop(t.Context()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	h.Reload(t.Context(), f1)
	if err := h.Stop(t.Context()); err != nil {
		t.Fatalf("second Stop: %v", err)
	}

	// Verify writeStatusText branch when Loaded=true and UpdatedAt=nil.
	var sb strings.Builder
	must(t, writeStatusText(&sb, cliStatusResult{
		Server: "ns1",
		GeoIP:  cliGeoIPStatus{Configured: true, Loaded: true},
	}))
	if !strings.Contains(sb.String(), "GeoIP: loaded\n") {
		t.Errorf("writeStatusText without updated_at:\n%s", sb.String())
	}

	// Verify answeredZones.ServedSnapshot returns empty snapshot while waiting for first copy.
	var health metrics.Health
	health.SetWaiting(true)
	az := answeredZones{health: &health}
	if snap := az.ServedSnapshot(); snap.Zones != nil || len(snap.Views(dnsName(t, testZone))) != 0 {
		t.Errorf("answeredZones.ServedSnapshot while waiting = %+v, want empty", snap)
	}
}

// TestGeoIPHolderReloadPreservesValidDB verifies that changing geoip.file via Reload
// reuses the active watcher through SetFile so a missing or corrupt replacement path
// preserves the last valid MMDB database, a subsequent valid path updates lookups, and
// Reload("") stops and clears the holder.
func TestGeoIPHolderReloadPreservesValidDB(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "valid1.mmdb")
	f2 := filepath.Join(dir, "valid2.mmdb")
	missing := filepath.Join(dir, "missing.mmdb")
	corrupt := filepath.Join(dir, "corrupt.mmdb")

	writeTestMMDB(t, f1, map[string]string{"203.0.113.0/24": "BR"})
	writeTestMMDB(t, f2, map[string]string{"203.0.113.0/24": "JP"})
	must(t, os.WriteFile(corrupt, []byte("not-a-valid-mmdb"), 0o600))

	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "ns1.test",
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	must(t, err)

	ip := netip.MustParseAddr("203.0.113.42")
	h := newGeoIPHolder(t.Context(), f1, time.Hour, logger)
	t.Cleanup(func() { _ = h.Stop(context.WithoutCancel(t.Context())) })

	// (a) Initial valid MMDB resolves country as expected.
	if cc, ok := h.Country(ip); !ok || cc != "BR" {
		t.Fatalf("initial Country = (%q, %v), want (BR, true)", cc, ok)
	}
	if st := h.Status(); !st.Configured || !st.Loaded || st.Err != nil {
		t.Fatalf("initial Status = %+v, want configured=true loaded=true err=nil", st)
	}

	// (b1) Reload to a missing file path preserves previous valid DB (Loaded == true).
	h.Reload(t.Context(), missing)
	if cc, ok := h.Country(ip); !ok || cc != "BR" {
		t.Fatalf("Country after reload to missing path = (%q, %v), want (BR, true)", cc, ok)
	}
	if st := h.Status(); !st.Configured || !st.Loaded || st.Err == nil {
		t.Fatalf("Status after reload to missing path = %+v, want configured=true loaded=true err!=nil", st)
	}

	// (b2) Reload to a corrupt file path also preserves previous valid DB (Loaded == true).
	h.Reload(t.Context(), corrupt)
	if cc, ok := h.Country(ip); !ok || cc != "BR" {
		t.Fatalf("Country after reload to corrupt path = (%q, %v), want (BR, true)", cc, ok)
	}
	if st := h.Status(); !st.Configured || !st.Loaded || st.Err == nil {
		t.Fatalf("Status after reload to corrupt path = %+v, want configured=true loaded=true err!=nil", st)
	}

	// (c) Subsequent reload to a second valid MMDB updates lookups cleanly.
	h.Reload(t.Context(), f2)
	if cc, ok := h.Country(ip); !ok || cc != "JP" {
		t.Fatalf("Country after reload to f2 = (%q, %v), want (JP, true)", cc, ok)
	}
	if st := h.Status(); !st.Configured || !st.Loaded || st.Err != nil {
		t.Fatalf("Status after reload to f2 = %+v, want configured=true loaded=true err=nil", st)
	}

	// (d) Reload("") stops and clears the holder (Loaded == false, Configured == false).
	h.Reload(t.Context(), "")
	if cc, ok := h.Country(ip); ok || cc != "" {
		t.Fatalf("Country after Reload(\"\") = (%q, %v), want (\"\", false)", cc, ok)
	}
	if st := h.Status(); st.Configured || st.Loaded || st.Err != nil {
		t.Fatalf("Status after Reload(\"\") = %+v, want zero status", st)
	}

	// Re-enabling after Reload("") starts a fresh watcher cleanly.
	h.Reload(t.Context(), f1)
	if cc, ok := h.Country(ip); !ok || cc != "BR" {
		t.Fatalf("Country after re-enabling f1 = (%q, %v), want (BR, true)", cc, ok)
	}

	must(t, h.Stop(t.Context()))
	must(t, logger.Shutdown(t.Context()))

	// Verify Watcher.SetFile emitted exactly one structured Warn per failed reload
	// (2 total: missing + corrupt), with no duplicate Warn from geoipHolder.Reload.
	var warnMsgs []string
	for line := range strings.SplitSeq(strings.TrimSpace(logBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		must(t, json.Unmarshal([]byte(line), &rec))
		if rec["level"] == "warn" {
			msg, _ := rec["msg"].(string)
			warnMsgs = append(warnMsgs, msg)
		}
	}
	if len(warnMsgs) != 2 {
		t.Fatalf("Warn log count = %d (%v), want exactly 2 (1 per failed reload):\n%s", len(warnMsgs), warnMsgs, logBuf.String())
	}
	for i, msg := range warnMsgs {
		if msg != "geoip database reload failed; keeping previous database" {
			t.Errorf("warn[%d] msg = %q, want %q", i, msg, "geoip database reload failed; keeping previous database")
		}
	}
	if strings.Contains(logBuf.String(), "geoip database path reload failed") {
		t.Errorf("unexpected duplicate geoipHolder Warn in logs:\n%s", logBuf.String())
	}
}

// TestDoTTLSConfigWithACME verifies dotTLSConfig returns nil without a certificate provider and
// wraps an ACME manager so DoT connections never receive TLS-ALPN-01 challenge certificates.
func TestDoTTLSConfigWithACME(t *testing.T) {
	s := &server{}
	if cfg := s.dotTLSConfig(); cfg != nil {
		t.Fatalf("dotTLSConfig without provider = %v, want nil", cfg)
	}

	dir := t.TempDir()
	mgr, err := cert.NewACME(cert.ACMEConfig{
		Domain:      "ns1.example.net",
		AcceptTerms: true,
		DataDir:     dir,
	})
	must(t, err)
	s.acme = mgr
	s.certProvider = mgr
	tlsCfg := s.dotTLSConfig()
	if tlsCfg == nil || tlsCfg.MinVersion != tls.VersionTLS12 || len(tlsCfg.NextProtos) != 1 || tlsCfg.NextProtos[0] != "dot" {
		t.Fatalf("unexpected ACME dotTLSConfig: %+v", tlsCfg)
	}
	// Passing an acme-tls/1 ClientHello must NOT look up TLS-ALPN-01 challenges; it returns the normal ACME error (no cert yet).
	_, err = tlsCfg.GetCertificate(&tls.ClientHelloInfo{
		ServerName:      "ns1.example.net",
		SupportedProtos: []string{cert.ALPNProto},
	})
	if err == nil || strings.Contains(err.Error(), "TLS-ALPN-01") {
		t.Errorf("DoT GetCertificate must ignore TLS-ALPN-01 challenges, got err=%v", err)
	}
	// Ensure geoip.Status type is referenced cleanly.
	var _ geoip.Status
}

// TestAudit015GeoIPHolderImplementsGeoIPPrefix verifies that production *geoipHolder
// satisfies dnsserver.GeoIPPrefix and preserves real MMDB prefix depth for both mapped
// and unmapped ECS client IPs so country-only zones never return SCOPE=0.
func TestAudit015GeoIPHolderImplementsGeoIPPrefix(t *testing.T) {
	var _ dnsserver.GeoIPPrefix = (*geoipHolder)(nil)

	var nilHolder *geoipHolder
	if cc, bits, ok := nilHolder.CountryPrefix(netip.MustParseAddr("203.0.113.1")); ok || cc != "" || bits != 0 {
		t.Fatalf("nil CountryPrefix = (%q, %d, %v), want empty", cc, bits, ok)
	}

	dir := t.TempDir()
	mmdbPath := filepath.Join(dir, "country.mmdb")
	writeTestMMDB(t, mmdbPath, map[string]string{
		"203.0.113.0/24": "BR",
	})

	h := newGeoIPHolder(t.Context(), mmdbPath, time.Hour, nil)
	t.Cleanup(func() { _ = h.Stop(context.WithoutCancel(t.Context())) })

	if cc, bits, ok := h.CountryPrefix(netip.MustParseAddr("203.0.113.42")); !ok || cc != "BR" || bits != 24 {
		t.Fatalf("mapped CountryPrefix = (%q, %d, %v), want (BR, 24, true)", cc, bits, ok)
	}
	if cc, bits, ok := h.CountryPrefix(netip.MustParseAddr("198.51.100.42")); ok || cc != "" || bits <= 0 {
		t.Fatalf("unmapped CountryPrefix = (%q, %d, %v), want (\"\", >0, false)", cc, bits, ok)
	}

	// End-to-end Responder ECS query through *geoipHolder on a zone with ONLY a public country view.
	ctx := t.Context()
	db, err := store.Open(ctx, t.TempDir())
	must(t, err)
	t.Cleanup(func() { _ = db.Close() })

	z := dnsName(t, "geoecs.example.")
	www := dnsName(t, "www.geoecs.example.")
	parseSet := func(owner dns.Name, typ dns.Type, text string) *dns.RRset {
		t.Helper()
		set, err := dns.ParseRRset(owner, typ, 300, []string{text}, z)
		must(t, err)
		return &set
	}
	viewVal, err := store.EncodeViewData(store.ViewData{Priority: 10, Countries: []string{"BR"}})
	must(t, err)

	_, err = db.Commit(ctx, store.Edit{
		Source: store.SourceAPI,
		Author: "admin",
		Items: []store.EditItem{
			{Key: store.ZoneKey(z), Value: store.Value{Data: []byte("{}")}},
			{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: parseSet(z, dns.TypeSOA, "ns1.geoecs.example. hostmaster.geoecs.example. 1 3600 600 86400 300")}},
			{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: parseSet(z, dns.TypeNS, "ns1.geoecs.example.")}},
			{Key: store.RRsetKey(z, www, dns.TypeA), Value: store.Value{RRset: parseSet(www, dns.TypeA, "203.0.113.10")}},
			{Key: store.ZoneViewKey(z, "br"), Value: store.Value{Data: viewVal}},
			{Key: store.Key{Kind: store.KindRRset, Zone: z.Lower(), View: "br", Name: www.Lower(), Type: dns.TypeA}, Value: store.Value{RRset: parseSet(www, dns.TypeA, "203.0.113.77")}},
		},
	})
	must(t, err)

	zi, ok := db.ZoneInfo(store.ZoneKey(z))
	if !ok {
		t.Fatal("ZoneInfo missing")
	}
	_, err = db.SetZoneECS(ctx, store.ZoneECSChange{
		Zone: store.ZoneKey(z), Base: zi.Version, Enabled: true, Author: "admin", Source: store.SourceAPI,
	})
	must(t, err)

	resp := dnsserver.NewResponderWithOptions(dnsserver.ResponderOptions{
		Source: db,
		GeoIP:  h,
	})

	askECS := func(ip string) (dnsserver.Reply, dns.ECS) {
		t.Helper()
		var b dns.Builder
		buf := make([]byte, dns.MaxMessageLen)
		b.Reset(buf, dns.Header{ID: 0x2222})
		opt := (dns.ECS{Family: dns.ECSFamIPv4, SourcePrefix: 24, Addr: netip.MustParseAddr(ip)}).AppendWire(nil)
		must(t, b.SetEDNS(dns.EDNS{UDPSize: 1232, Options: dns.Options(opt)}))
		must(t, b.AddQuestion(dns.Question{Name: dnsName(t, "www.geoecs.example."), Type: dns.TypeA, Class: dns.ClassIN}))
		wire, err := b.Finish()
		must(t, err)
		rep := resp.Respond(make([]byte, dns.MaxMessageLen), dnsserver.Query{
			Message:   append([]byte(nil), wire...),
			Source:    netip.MustParseAddr("192.0.2.50"),
			Transport: dnsserver.UDP,
		})
		var m dns.Message
		must(t, m.Unpack(rep.Message))
		ecs, has, err := m.EDNS.Options.FirstECS()
		if err != nil || !has {
			t.Fatalf("missing ECS option: has=%v err=%v", has, err)
		}
		return rep, ecs
	}

	// Mapped IP -> matches "br" view with SCOPE=24.
	rep, gotECS := askECS("203.0.113.42")
	if rep.View != "br" || gotECS.ScopePrefix != 24 {
		t.Fatalf("mapped ECS via geoipHolder: view=%q scope=%d, want br scope=24", rep.View, gotECS.ScopePrefix)
	}
	// Unmapped IP -> default view with exact MMDB trie depth (< 24, proving GeoIPPrefix was used rather than fallbackBits=24 or 0).
	_, wantDepth, foundUnmapped := h.CountryPrefix(netip.MustParseAddr("198.51.100.0"))
	if foundUnmapped || wantDepth <= 0 || wantDepth >= 24 {
		t.Fatalf("expected unmapped MMDB depth in (0, 24), got (%d, %v)", wantDepth, foundUnmapped)
	}
	rep, gotECS = askECS("198.51.100.42")
	if rep.View != "" || int(gotECS.ScopePrefix) != wantDepth {
		t.Fatalf("unmapped ECS via geoipHolder: view=%q scope=%d, want default scope=%d", rep.View, gotECS.ScopePrefix, wantDepth)
	}
}
