package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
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
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/geoip"
)

func TestMMDBBuilderAndOpen(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "geo.mmdb")
	if err := writeMMDBFile(p, "10.221.42.22/32=BR,10.221.42.23/32=DE,2001:db8:cafe::/48=JP", 1700000999); err != nil {
		t.Fatalf("writeMMDBFile: %v", err)
	}
	db, err := geoip.Open(p)
	if err != nil {
		t.Fatalf("geoip.Open generated MMDB: %v", err)
	}
	for _, tc := range []struct {
		ip   string
		want string
		ok   bool
	}{
		{"10.221.42.22", "BR", true},
		{"10.221.42.23", "DE", true},
		{"2001:db8:cafe::1", "JP", true},
		{"10.221.42.99", "", false},
	} {
		got, ok := db.Country(netip.MustParseAddr(tc.ip))
		if ok != tc.ok || got != tc.want {
			t.Errorf("Country(%s) = (%q, %v), want (%q, %v)", tc.ip, got, ok, tc.want, tc.ok)
		}
	}

	if err := writeMMDBFile(p, "bad-entry", 0); err == nil {
		t.Error("expected error for malformed MMDB entry")
	}
	if err := writeMMDBFile(p, "not-a-cidr=BR", 0); err == nil {
		t.Error("expected error for invalid CIDR")
	}
	if err := writeMMDBFile(p, "10.0.0.1/32=BRA", 0); err == nil {
		t.Error("expected error for invalid country code")
	}

	// Also exercise /0 root insertion and >29-byte metadata/string encoding helpers.
	b := newMMDBBuilder()
	if err := b.addCountry("0.0.0.0/0", "US"); err != nil {
		t.Fatal(err)
	}
	if len(b.build()) == 0 {
		t.Fatal("empty MMDB bytes")
	}
	if len(mmdbEncHeader(mmdbTypeString, 35)) < 2 || len(mmdbEncHeader(mmdbTypeString, 300)) < 3 {
		t.Error("unexpected extended header encoding")
	}
	if len(mmdbEncUint16(0)) == 0 || len(mmdbEncUint16(300)) == 0 {
		t.Error("unexpected uint16 encoding")
	}
}

func TestCommonHelpersAndMetricsAndQueryLog(t *testing.T) {
	dir := t.TempDir()
	if err := generateSelfSignedCert(dir, []string{"views.test", "127.0.0.1", ""}); err != nil {
		t.Fatalf("generateSelfSignedCert: %v", err)
	}
	for _, f := range []string{"cert.pem", "key.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
	}

	beforeMetrics := `
# TYPE udns_dns_answer_seconds histogram
udns_dns_answer_seconds_bucket{transport="udp",le="0.0005"} 10
udns_dns_answer_seconds_bucket{transport="udp",le="0.005"} 10
udns_dns_answer_seconds_bucket{transport="udp",le="+Inf"} 10
udns_dns_answer_seconds_count{transport="udp"} 10
`
	afterMetrics := `
udns_dns_answer_seconds_bucket{transport="udp",le="0.0005"} 109
udns_dns_answer_seconds_bucket{transport="udp",le="0.005"} 110
udns_dns_answer_seconds_bucket{transport="udp",le="+Inf"} 110
udns_dns_answer_seconds_count{transport="udp"} 110
`
	hb, err := parseDNSHistogram(beforeMetrics, "udp")
	if err != nil {
		t.Fatal(err)
	}
	ha, err := parseDNSHistogram(afterMetrics, "udp")
	if err != nil {
		t.Fatal(err)
	}
	total, p99, ratio := histogramDeltaP99MS(hb, ha)
	if total != 100 || p99 > 0.6 || ratio < 0.999 {
		t.Errorf("histogramDeltaP99MS = (%d, %.2f, %.4f)", total, p99, ratio)
	}
	if tot, _, _ := histogramDeltaP99MS(ha, ha); tot != 0 {
		t.Errorf("zero delta total = %d, want 0", tot)
	}

	qlogPath := filepath.Join(dir, "query.log")
	lines := strings.Join([]string{
		`{"name":"www.nsec3.views.test","type":"A","rcode":"NOERROR","transport":"udp","view":"v1-net"}`,
		`{"name":"www.nsec3.views.test","type":"A","rcode":"NOERROR","transport":"udp","view":null}`,
	}, "\n") + "\n"
	if err := os.WriteFile(qlogPath, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkQueryLogViews(qlogPath, []string{"v1-net"}, true); err != nil {
		t.Fatalf("checkQueryLogViews: %v", err)
	}
	if err := checkQueryLogViews(qlogPath, []string{"missing-view"}, true); err == nil {
		t.Error("expected missing view error")
	}

	// Status JSON validation.
	okAdmin := []byte(`{"geoip":{"configured":true,"loaded":false},"warnings":[{"code":"geoip_unavailable","detail":"GeoIP database unavailable."}]}`)
	if err := verifyStatusGeoIPJSON(okAdmin, true, false, true, "/secret/path.mmdb"); err != nil {
		t.Fatalf("verifyStatusGeoIPJSON admin: %v", err)
	}
	leaked := []byte(`{"geoip":{"configured":true,"loaded":false},"warnings":[{"code":"geoip_unavailable","detail":"failed to open /secret/path.mmdb"}]}`)
	if err := verifyStatusGeoIPJSON(leaked, true, false, true, "/secret/path.mmdb"); err == nil {
		t.Error("expected path leak detection")
	}
	okViewer := []byte(`{"geoip":{"configured":true,"loaded":false},"warnings":[]}`)
	if err := verifyStatusGeoIPJSON(okViewer, true, false, false, "/secret/path.mmdb"); err != nil {
		t.Fatalf("verifyStatusGeoIPJSON viewer: %v", err)
	}

	// Secret scan over log directory (specs/004:96).
	dataDir := filepath.Join(dir, "secret-scan-data")
	logDir := filepath.Join(dataDir, "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	masterKeyBytes := bytes.Repeat([]byte{0xab}, 32)
	if err := os.WriteFile(filepath.Join(dataDir, "master.key"), masterKeyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "query.log"), []byte(`{"name":"www.test","view":"v1-net"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	passCanary := "views-pass-" + strings.Repeat("1", 8)
	tokCanary := "udns_" + strings.Repeat("a", 16)
	known := map[string]string{
		"admin_pass":   passCanary,
		"bearer_token": tokCanary,
		"group_secret": strings.Repeat("g", 32),
		"backup_key":   strings.Repeat("b", 64),
		"tsig_secret":  strings.Repeat("t", 32),
	}
	if n, err := scanLogDirForSecrets(logDir, known); err != nil || n != 1 {
		t.Fatalf("clean scanLogDirForSecrets = (%d, %v), want (1, nil)", n, err)
	}
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"password", "leaked " + passCanary},
		{"bearer", "auth=" + tokCanary},
		{"pem", "-----BEGIN EC PRIVATE KEY-----"},
		{"master_key", fmt.Sprintf("mk=%x", masterKeyBytes)},
	} {
		leakFile := filepath.Join(logDir, "service.log")
		if err := os.WriteFile(leakFile, []byte(tc.payload+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := scanLogDirForSecrets(logDir, known); err == nil {
			t.Errorf("scanLogDirForSecrets did not detect %s leak", tc.name)
		}
		_ = os.Remove(leakFile)
	}
}

// startFakeDNS starts a local UDP and TCP DNS responder answering configured A/AAAA/TXT records with fake RRSIG.
func startFakeDNS(t *testing.T, handler func(q dns.Question) (dns.RCode, []dns.Record, bool)) (addr string, closeFn func()) {
	t.Helper()
	var (
		lc      net.ListenConfig
		pc      net.PacketConn
		ln      net.Listener
		udpAddr *net.UDPAddr
		lastErr error
	)
	for range 64 {
		p, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		if err != nil {
			lastErr = err
			continue
		}
		ua, ok := p.LocalAddr().(*net.UDPAddr)
		if !ok {
			_ = p.Close()
			t.Fatal("expected *net.UDPAddr")
		}
		l, err := lc.Listen(t.Context(), "tcp", ua.String())
		if err != nil {
			_ = p.Close()
			lastErr = err
			continue
		}
		pc, ln, udpAddr = p, l, ua
		break
	}
	if pc == nil || ln == nil {
		t.Fatalf("allocate UDP+TCP fake DNS port: %v", lastErr)
	}

	buildReply := func(reqWire []byte) []byte {
		var m dns.Message
		if err := m.Unpack(reqWire); err != nil || !m.HasQuestion {
			return nil
		}
		rc, recs, ad := handler(m.Question)
		var buf [2048]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{
			ID:            m.Header.ID,
			Response:      true,
			Authoritative: true,
			AuthenticData: ad,
			RCode:         rc,
		})
		_ = b.AddQuestion(m.Question)
		for _, r := range recs {
			_ = b.AddRecord(dns.SectionAnswer, r)
		}
		if m.HasEDNS {
			_ = b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: m.EDNS.DO})
		}
		out, _ := b.Finish()
		cp := make([]byte, len(out))
		copy(cp, out)
		return cp
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if rep := buildReply(buf[:n]); rep != nil {
				_, _ = pc.WriteTo(rep, from)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				raw := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(conn, raw); err != nil {
					return
				}
				if rep := buildReply(raw); rep != nil {
					framed := make([]byte, 2+len(rep))
					binary.BigEndian.PutUint16(framed[:2], uint16(len(rep))) //nolint:gosec // G115: synthetic DNS reply < 1 KiB
					copy(framed[2:], rep)
					_, _ = conn.Write(framed)
				}
			}(c)
		}
	}()

	return udpAddr.String(), func() {
		_ = pc.Close()
		_ = ln.Close()
		wg.Wait()
	}
}

func makeSignedRecord(t *testing.T, owner string, typ dns.Type, val string) []dns.Record {
	t.Helper()
	n := mustParseName(owner)
	set, err := dns.ParseRRset(n, typ, 300, []string{val}, n)
	if err != nil {
		t.Fatalf("ParseRRset(%s %s %s): %v", owner, typ, val, err)
	}
	var out []dns.Record
	for r := range set.Records() {
		out = append(out, r)
	}
	// Synthetic RRSIG wire record (type covered + alg + labels + origTTL + exp + inc + tag + signer + sig).
	sigData := make([]byte, 19+1+4)
	binary.BigEndian.PutUint16(sigData[0:2], uint16(typ))
	sigData[2] = 13
	sigData[3] = 2
	out = append(out, dns.Record{Name: n, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, Data: sigData})
	return out
}

func TestSeedV010AndUpgradeFlow(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	metaPath := filepath.Join(dir, "meta.json")
	var out bytes.Buffer
	if err := seedV010Database(t.Context(), dataDir, "PermSecret-1234", "ReaderSecret-1234", metaPath, &out); err != nil {
		t.Fatalf("seedV010Database: %v", err)
	}
	meta, err := loadUpgradeMeta(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(meta.DSRecords) != 1 || meta.AdminToken == "" {
		t.Fatalf("unexpected upgrade meta: %+v", meta)
	}

	// Fake DNS responding pre-view and post-view values.
	var corpAdded atomic.Bool
	dnsAddr, stopDNS := startFakeDNS(t, func(q dns.Question) (dns.RCode, []dns.Record, bool) {
		name := strings.ToLower(q.Name.String())
		switch {
		case name == "www."+upgradeZoneFQDN && q.Type == dns.TypeA:
			if corpAdded.Load() {
				return dns.RCodeNoError, makeSignedRecord(t, name, dns.TypeA, "198.51.100.42"), true
			}
			return dns.RCodeNoError, makeSignedRecord(t, name, dns.TypeA, "192.0.2.10"), true
		case name == "v6."+upgradeZoneFQDN && q.Type == dns.TypeAAAA:
			return dns.RCodeNoError, makeSignedRecord(t, name, dns.TypeAAAA, "2001:db8::10"), true
		case name == "note."+upgradeZoneFQDN && q.Type == dns.TypeTXT:
			return dns.RCodeNoError, makeSignedRecord(t, name, dns.TypeTXT, `"v010-preserved"`), true
		}
		return dns.RCodeNXDomain, nil, true
	})
	defer stopDNS()

	// Parse DS components for mock API response.
	parts := strings.Fields(meta.DSRecords[0])
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "sess-1", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
			var tag, alg, dt int
			_, _ = fmt.Sscanf(parts[0]+" "+parts[1]+" "+parts[2], "%d %d %d", &tag, &alg, &dt)
			_, _ = fmt.Fprintf(w, `{"state":"active","ds":[{"key_tag":%d,"algorithm":%d,"digest_type":%d,"digest":%q}]}`, tag, alg, dt, parts[3])
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrsets/www/A"):
			_, _ = io.WriteString(w, `{"records":["192.0.2.10"]}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tsig-keys"):
			_, _ = io.WriteString(w, `{"items":[{"name":"legacy-key"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users":
			_, _ = io.WriteString(w, `{"items":[{"username":"admin"},{"username":"viewer"}]}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/views"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/www/A"):
			corpAdded.Store(true)
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/views"):
			_, _ = io.WriteString(w, `{"items":[{"name":"corp"},{"name":"geo-br"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	if err := checkUpgrade(t.Context(), srv.URL, dnsAddr, "PermSecret-1234", "ReaderSecret-1234", metaPath, "10.0.0.0/8", true, &out); err != nil {
		t.Fatalf("checkUpgrade (addViews=true): %v", err)
	}
	if err := checkUpgrade(t.Context(), srv.URL, dnsAddr, "PermSecret-1234", "ReaderSecret-1234", metaPath, "10.0.0.0/8", false, &out); err != nil {
		t.Fatalf("checkUpgrade (addViews=false): %v", err)
	}
}

func TestScenariosSetupVerifyNoGeoAndSync(t *testing.T) {
	// Generate a real DNSKEY so extractDSEntries exercises DNSKEY->DS derivation too.
	key, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dnskeyText := string(dns.AppendData(nil, dns.TypeDNSKEY, key.Public().AppendData(nil)))

	dnsAddr, stopDNS := startFakeDNS(t, func(q dns.Question) (dns.RCode, []dns.Record, bool) {
		name := strings.ToLower(q.Name.String())
		exp := viewExpectations["v1-net"]
		switch {
		case strings.HasPrefix(name, "shared.") && q.Type == dns.TypeA:
			return dns.RCodeNoError, makeSignedRecord(t, name, dns.TypeA, sharedAValue), true
		case strings.HasPrefix(name, "shared.") && q.Type == dns.TypeTXT:
			return dns.RCodeNoError, nil, true
		case strings.HasPrefix(name, "www.nogeo.") && q.Type == dns.TypeA:
			return dns.RCodeNoError, makeSignedRecord(t, name, dns.TypeA, "192.0.2.1"), true
		case strings.HasPrefix(name, "www.") && q.Type == dns.TypeA:
			return dns.RCodeNoError, makeSignedRecord(t, name, dns.TypeA, exp.WWW), true
		case strings.HasPrefix(name, "probe.wild.") && q.Type == dns.TypeA:
			return dns.RCodeNoError, makeSignedRecord(t, name, dns.TypeA, exp.Wild), true
		default:
			return dns.RCodeNXDomain, nil, true
		}
	})
	defer stopDNS()

	var syncDeleted atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "sess-" + body["username"], Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/query-log":
			_, _ = io.WriteString(w, `{"version":"v1"}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/query-log":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/"):
			if r.Header.Get("If-Match") != "" {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusCreated)
			}
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/rrsets/"):
			w.Header().Set("ETag", `"v1"`)
			_, _ = io.WriteString(w, `{"records":["198.51.100.1"]}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
			w.Header().Set("ETag", `"d1"`)
			_, _ = fmt.Fprintf(w, `{"keys":[{"dnskey":%q}]}`, dnskeyText)
		case r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/dnssec/enable") || strings.HasSuffix(r.URL.Path, "/dnssec/set-denial")):
			w.Header().Set("ETag", `"d2"`)
			_, _ = fmt.Fprintf(w, `{"keys":[{"dnskey":%q}]}`, dnskeyText)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/views"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/views"):
			if syncDeleted.Load() {
				_, _ = io.WriteString(w, `{"items":[{"name":"view-br"}]}`)
			} else {
				_, _ = io.WriteString(w, `{"items":[{"name":"view-br"},{"name":"view-de"}]}`)
			}
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/views/view-de"):
			w.Header().Set("ETag", `"vd1"`)
			_, _ = io.WriteString(w, `{"name":"view-de"}`)
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/views/view-de"):
			syncDeleted.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/users":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/permissions/"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/status":
			if strings.Contains(r.Header.Get("Cookie"), "sess-admin") {
				_, _ = io.WriteString(w, `{"geoip":{"configured":true,"loaded":false},"warnings":[{"code":"geoip_unavailable","detail":"GeoIP unavailable."}]}`)
			} else {
				_, _ = io.WriteString(w, `{"geoip":{"configured":true,"loaded":false},"warnings":[]}`)
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	anchorsPath := filepath.Join(dir, "anchors.json")
	var out bytes.Buffer
	if err := setupViewsZones(t.Context(), setupViewsOptions{
		baseURL: srv.URL, dnsAddr: dnsAddr,
		bootPass: "boot-pass-123", permPass: "perm-pass-123",
		c1IP: "10.221.42.21", c3IP: "10.221.42.23", c4IP: "10.221.42.24", c5IP: "10.221.42.25",
		anchorsPath: anchorsPath,
	}, &out); err != nil {
		t.Fatalf("setupViewsZones: %v", err)
	}

	// Verify verifyView with mocked delv and unbound pointing at our fake DNS.
	origExec := toolExec
	origUnbound := unboundRunner
	t.Cleanup(func() {
		toolExec = origExec
		unboundRunner = origUnbound
	})
	toolExec = func(_ context.Context, _ string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "missing.") || strings.Contains(joined, "only-v2-br."):
			return "; fully validated\n;-$NXDOMAIN\n", nil
		case strings.Contains(joined, "-t TXT") && strings.Contains(joined, "shared."):
			return "; fully validated\n;-$NXRRSET\n", nil
		case strings.Contains(joined, "www."):
			return "; fully validated\nwww. 300 IN A 192.0.2.11\n", nil
		case strings.Contains(joined, "v6."):
			return "; fully validated\nv6. 300 IN AAAA 2001:db8::11\n", nil
		case strings.Contains(joined, "note."):
			return "; fully validated\nnote. 300 IN TXT \"view=v1-net\"\n", nil
		case strings.Contains(joined, "shared."):
			return "; fully validated\nshared. 300 IN A 192.0.2.99\n", nil
		case strings.Contains(joined, "probe.wild."):
			return "; fully validated\nprobe.wild. 300 IN A 192.0.2.111\n", nil
		}
		return "; fully validated\n", nil
	}
	unboundRunner = func(_ context.Context, _, _ string, _ map[string][]dsEntry) (string, func(), error) {
		return dnsAddr, func() {}, nil
	}

	if err := verifyView(t.Context(), dnsAddr, "v1-net", anchorsPath, &out); err != nil {
		t.Fatalf("verifyView: %v", err)
	}
	if err := verifyView(t.Context(), dnsAddr, "unknown-view", anchorsPath, &out); err == nil {
		t.Error("expected error for unknown view")
	}

	// Test delv output judge negative branches + config formatting.
	if err := judgeDelvOutput("; unsigned answer\n", delvCase{wantValue: "1.2.3.4"}); err == nil {
		t.Error("expected error for unsigned delv output")
	}
	if err := judgeDelvOutput("; fully validated\nwww. 300 IN A 1.2.3.4\n", delvCase{wantNXDomain: true}); err == nil {
		t.Error("expected error when NXDOMAIN missing")
	}
	if err := judgeDelvOutput("; fully validated\nwww. 300 IN A 1.2.3.4\n", delvCase{wantNoData: true}); err == nil {
		t.Error("expected error when NODATA missing")
	}
	if err := judgeDelvOutput("; fully validated\n;-$NXDOMAIN\n", delvCase{wantValue: "1.2.3.4"}); err == nil {
		t.Error("expected error when negative proof returned for positive case")
	}
	cfg := formatUnboundConfig(5353, "10.0.0.1:2053", map[string][]dsEntry{
		zoneNSEC3: {{Tag: 123, Algorithm: 13, DigestType: 2, Digest: "abcd"}},
	})
	if !strings.Contains(cfg, "stub-addr: 10.0.0.1@2053") || !strings.Contains(cfg, "trust-anchor:") {
		t.Errorf("unexpected unbound config:\n%s", cfg)
	}
	if p, err := pickFreePort(t.Context()); err != nil || p <= 0 {
		t.Errorf("pickFreePort = (%d, %v)", p, err)
	}

	if err := checkNoGeoIP(t.Context(), srv.URL, dnsAddr, "boot-123", "perm-123", "view-123", "/missing.mmdb", &out); err != nil {
		t.Fatalf("checkNoGeoIP: %v", err)
	}
	if err := setupSyncViews(t.Context(), srv.URL, srv.URL, srv.URL, "boot-123", "perm-123", &out); err != nil {
		t.Fatalf("setupSyncViews: %v", err)
	}
	if err := mutateSyncViews(t.Context(), srv.URL, srv.URL, srv.URL, "perm-123", &out); err != nil {
		t.Fatalf("mutateSyncViews: %v", err)
	}
}

func TestSeedBenchAndRunBenchAndCLI(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "bench-data")
	mmdbPath := filepath.Join(dir, "bench.mmdb")
	var out bytes.Buffer

	if err := seedBenchDatabase(t.Context(), dataDir, mmdbPath, "BenchSecret-1234", 2, 2, &out); err != nil {
		t.Fatalf("seedBenchDatabase: %v", err)
	}

	// Fake DNS responder returning distinct view IPs per source IP (using 127.0.0.1..6 when supported,
	// or verifying bench helper with single-IP loopback).
	var calls atomic.Uint64
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			calls.Add(1)
			var m dns.Message
			if err := m.Unpack(buf[:n]); err != nil || !m.HasQuestion {
				continue
			}
			lastOctet := 1
			if strings.Contains(strings.ToLower(m.Question.Name.String()), "zv001.") {
				lastOctet = 2
			}
			ip := fmt.Sprintf("192.0.2.%d", lastOctet)
			if ua, ok := from.(*net.UDPAddr); ok {
				for _, vs := range benchViewSpecs {
					if ua.IP.String() == vs.sourceIP {
						ip = fmt.Sprintf("198.51.%d.%d", vs.wwwOctet, lastOctet)
						break
					}
				}
			}
			var rbuf [1024]byte
			var b dns.Builder
			b.Reset(rbuf[:], dns.Header{ID: m.Header.ID, Response: true, Authoritative: true})
			_ = b.AddQuestion(m.Question)
			for _, rec := range makeSignedRecord(t, m.Question.Name.String(), dns.TypeA, ip) {
				_ = b.AddRecord(dns.SectionAnswer, rec)
			}
			_ = b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true})
			wire, _ := b.Finish()
			_, _ = pc.WriteTo(wire, from)
		}
	}()

	metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Load()
		_, _ = fmt.Fprintf(w, "udns_dns_answer_seconds_bucket{transport=\"udp\",le=\"0.0005\"} %d\n", n)
		_, _ = fmt.Fprintf(w, "udns_dns_answer_seconds_bucket{transport=\"udp\",le=\"0.005\"} %d\n", n)
		_, _ = fmt.Fprintf(w, "udns_dns_answer_seconds_bucket{transport=\"udp\",le=\"+Inf\"} %d\n", n)
		_, _ = fmt.Fprintf(w, "udns_dns_answer_seconds_count{transport=\"udp\"} %d\n", n)
	}))
	defer metricsSrv.Close()

	// Exercise full runViewsBench with single-IP loopback (works identically on macOS and Linux).
	origIPs := benchSourceIPs
	benchSourceIPs = []string{"127.0.0.1"}
	t.Cleanup(func() { benchSourceIPs = origIPs })
	if err := runViewsBench(t.Context(), benchOptions{
		dnsAddr:    pc.LocalAddr().String(),
		metricsURL: metricsSrv.URL,
		numZones:   2,
		targetQPS:  400,
		minQPS:     50,
		workers:    4,
		warmup:     50 * time.Millisecond,
		duration:   150 * time.Millisecond,
	}, &out); err != nil {
		t.Fatalf("runViewsBench: %v", err)
	}

	// Test CLI run() dispatcher across subcommands.
	var stdout, stderr bytes.Buffer
	if err := run(t.Context(), nil, &stdout, &stderr); err == nil {
		t.Error("expected usage error with no args")
	}
	if err := run(t.Context(), []string{"unknown"}, &stdout, &stderr); err == nil {
		t.Error("expected error for unknown subcommand")
	}
	if err := run(t.Context(), []string{"cert", "-dir", filepath.Join(dir, "cli-cert"), "-hosts", "a.test"}, &stdout, &stderr); err != nil {
		t.Fatalf("run cert: %v", err)
	}
	if err := run(t.Context(), []string{"mmdb", "-out", filepath.Join(dir, "cli.mmdb"), "-spec", "10.0.0.1/32=BR"}, &stdout, &stderr); err != nil {
		t.Fatalf("run mmdb: %v", err)
	}
	stFile := filepath.Join(dir, "status.json")
	if err := os.WriteFile(stFile, []byte(`{"geoip":{"configured":true,"loaded":false},"warnings":[{"code":"geoip_unavailable","detail":"no db"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"check-cli-status", "-file", stFile, "-missing-path", "/secret"}, &stdout, &stderr); err != nil {
		t.Fatalf("run check-cli-status: %v", err)
	}
	if err := run(t.Context(), []string{"check-query", "-dns", pc.LocalAddr().String(), "-qname", "www." + benchZoneName(0), "-want", "198.51.11.1", "-timeout", "2s"}, &stdout, &stderr); err != nil {
		t.Fatalf("run check-query: %v", err)
	}
	qlPath := filepath.Join(dir, "cli-query.log")
	if err := os.WriteFile(qlPath, []byte(`{"name":"www","view":"v1-net"}`+"\n"+`{"name":"www","view":null}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"check-qlog", "-file", qlPath, "-views", "v1-net"}, &stdout, &stderr); err != nil {
		t.Fatalf("run check-qlog: %v", err)
	}
	if err := run(t.Context(), []string{"seed-v010", "-dir", filepath.Join(dir, "cli-v010"), "-admin-pass", "CliPerm-1234", "-viewer-pass", "CliRead-1234", "-meta", filepath.Join(dir, "cli-meta.json")}, &stdout, &stderr); err != nil {
		t.Fatalf("run seed-v010: %v", err)
	}
	if err := run(t.Context(), []string{"seed-bench", "-dir", filepath.Join(dir, "cli-bench"), "-mmdb", filepath.Join(dir, "cli-bench.mmdb"), "-admin-pass", "CliBench-1234", "-zones", "1", "-hosts", "1"}, &stdout, &stderr); err != nil {
		t.Fatalf("run seed-bench: %v", err)
	}
	// On macOS, /sys/fs/cgroup does not exist; on Linux containers it does. Both paths are exercised cleanly.
	_ = run(t.Context(), []string{"proc-mem", "-label", "unit", "-max-mib", "65536"}, &stdout, &stderr)
	// Also test flag parse error paths on remaining subcommands.
	for _, sub := range []string{"check-upgrade", "setup-views", "verify-view", "check-nogeo", "setup-sync", "mutate-sync", "bench"} {
		if err := run(t.Context(), []string{sub, "-bad-flag"}, &stdout, &stderr); err == nil {
			t.Errorf("expected flag parse error for %s", sub)
		}
	}
}
