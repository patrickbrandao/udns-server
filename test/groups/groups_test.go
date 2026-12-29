package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// mockDNSResponder starts a local UDP+TCP DNS server answering queries via handler.
func startMockDNS(t *testing.T, handler func(q dns.Question, do bool) (dns.RCode, bool, []dns.Record)) string {
	t.Helper()
	var (
		lc   net.ListenConfig
		pc   net.PacketConn
		ln   net.Listener
		addr string
		err  error
	)
	for range 16 {
		pc, err = lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		addr = pc.LocalAddr().String()
		ln, err = lc.Listen(t.Context(), "tcp", addr)
		if err == nil {
			break
		}
		_ = pc.Close()
		pc = nil
	}
	if err != nil || pc == nil || ln == nil {
		t.Fatalf("bind mock UDP+TCP DNS port: %v", err)
	}
	t.Cleanup(func() {
		_ = pc.Close()
		_ = ln.Close()
	})

	replyWire := func(reqRaw []byte) []byte {
		var req dns.Message
		if err := req.Unpack(reqRaw); err != nil {
			return nil
		}
		q := req.Question
		do := req.HasEDNS && req.EDNS.DO
		rc, ad, answers := handler(q, do)
		var buf [4096]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{
			ID:               req.Header.ID,
			Response:         true,
			Authoritative:    true,
			RecursionDesired: req.Header.RecursionDesired,
			AuthenticData:    ad,
			RCode:            rc,
		})
		_ = b.AddQuestion(q)
		for _, rr := range answers {
			_ = b.AddRecord(dns.SectionAnswer, rr)
		}
		if do {
			_ = b.SetEDNS(dns.EDNS{UDPSize: 1232, DO: true})
		}
		msg, err := b.Finish()
		if err != nil {
			return nil
		}
		out := make([]byte, len(msg))
		copy(out, msg)
		return out
	}

	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := replyWire(buf[:n]); len(resp) > 0 {
				_, _ = pc.WriteTo(resp, raddr)
			}
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var lbuf [2]byte
				if _, err := io.ReadFull(c, lbuf[:]); err != nil {
					return
				}
				raw := make([]byte, binary.BigEndian.Uint16(lbuf[:]))
				if _, err := io.ReadFull(c, raw); err != nil {
					return
				}
				if resp := replyWire(raw); len(resp) > 0 {
					framed := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(framed[:2], uint16(len(resp))) //nolint:gosec // G115: short DNS test message
					copy(framed[2:], resp)
					_, _ = c.Write(framed)
				}
			}(conn)
		}
	}()
	return addr
}

func mustRR(t *testing.T, owner string, typ dns.Type, val string) dns.Record {
	t.Helper()
	n, err := dns.ParseName(owner)
	if err != nil {
		t.Fatalf("ParseName(%q): %v", owner, err)
	}
	set, err := dns.ParseRRset(n, typ, 300, []string{val}, n)
	if err != nil {
		t.Fatalf("ParseRRset(%q, %s, %q): %v", owner, typ, val, err)
	}
	for r := range set.Records() {
		return r
	}
	t.Fatalf("no record produced for %s %s", owner, typ)
	return dns.Record{}
}

func dummyRRSIG(owner string) dns.Record {
	n, _ := dns.ParseName(owner)
	// Minimal syntactically valid RRSIG rdata (type covered=A, alg=13, labels=2, ttl=300, exp, inc, tag, signer=".", sig=4 bytes).
	rdata := make([]byte, 18+1+4)
	binary.BigEndian.PutUint16(rdata[0:2], uint16(dns.TypeA))
	rdata[2] = 13
	rdata[3] = 2
	binary.BigEndian.PutUint32(rdata[4:8], 300)
	return dns.Record{Name: n, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, Data: rdata}
}

func TestCLIUsageAndCert(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cert")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"cert", "-dir", dir, "-hosts", "ns1,127.0.0.1"}, &out); err != nil {
		t.Fatalf("cert: %v", err)
	}
	for _, f := range []string{"cert.pem", "key.pem"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Size() == 0 {
			t.Fatalf("missing %s: err=%v", f, err)
		}
	}

	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"cert"},
		{"setup-scale"},
		{"propagate-edit"},
		{"validate-dnssec"},
		{"precedence"},
		{"cname-isolation"},
		{"detach-materialize"},
		{"scan-secrets"},
		{"scan-secrets", "-dir", t.TempDir(), "-secret-file", "badformat"},
	} {
		if err := runMain(t.Context(), args, io.Discard); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}
}

func TestDSEntriesAndSecretScan(t *testing.T) {
	// Derive DS from a real ECDSA P-256 DNSKEY when ds[] is absent.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes := make([]byte, 64)
	key.X.FillBytes(pubBytes[:32])
	key.Y.FillBytes(pubBytes[32:])
	dnskeyText := "257 3 13 " + base64.StdEncoding.EncodeToString(pubBytes)
	raw, err := json.Marshal(map[string]any{
		"keys": []map[string]any{{"dnskey": dnskeyText}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ds, err := extractDSEntries("z001.groups.test", raw)
	if err != nil || len(ds) != 1 || ds[0].Algorithm != 13 || ds[0].DigestType != 2 || len(ds[0].Digest) != 64 {
		t.Fatalf("extractDSEntries derived = %+v err=%v", ds, err)
	}

	// Direct DS passthrough.
	dsRaw, err := json.Marshal(map[string]any{"ds": ds})
	if err != nil {
		t.Fatal(err)
	}
	ds2, err := extractDSEntries("z001.groups.test", dsRaw)
	if err != nil || !slices.Equal(ds2, ds) {
		t.Fatalf("extractDSEntries passthrough = %+v err=%v", ds2, err)
	}

	// Error cases.
	if _, err := extractDSEntries("z001.groups.test", []byte(`{}`)); err == nil {
		t.Error("expected error for empty dnssec JSON")
	}

	// Secret scanning: clean dir + secret file + leak detection.
	logDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(logDir, "ns1.log"), []byte("info server ready\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secFile := filepath.Join(t.TempDir(), "master.key")
	secBytes := bytes.Repeat([]byte{0x42}, 32)
	if err := os.WriteFile(secFile, secBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GROUPS_SECRET_TEST", "MySuperSecretTestPass1")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"scan-secrets", "-dir", logDir, "-secret-file", "mk=" + secFile}, &out); err != nil {
		t.Fatalf("clean scan-secrets failed: %v", err)
	}
	if !strings.Contains(out.String(), "0 leaks") {
		t.Fatalf("unexpected scan output: %s", out.String())
	}

	// Plant a leak -> must fail!
	if err := os.WriteFile(filepath.Join(logDir, "leak.log"), []byte("oops MySuperSecretTestPass1 leaked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMain(t.Context(), []string{"scan-secrets", "-dir", logDir}, io.Discard); err == nil {
		t.Fatal("expected secret leak error")
	}
	if _, err := scanLogDirForSecrets(t.TempDir(), nil); err == nil {
		t.Error("expected error for empty log directory")
	}
	if _, err := loadSecretFileForms("short", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("expected error for missing secret file")
	}

	// Check proc-mem on Linux (where /sys/fs/cgroup exists inside the test container).
	if runtime.GOOS == "linux" {
		if err := runMain(t.Context(), []string{"proc-mem", "-label", "unit", "-max-mib", "65536"}, io.Discard); err != nil {
			t.Logf("proc-mem on linux host: %v", err)
		}
	}
}

func TestValidateDNSSECHelpersAndMock(t *testing.T) {
	// Exercise judgeDelvOutput branches.
	if err := judgeDelvOutput("; fully validated\nwww.z001.groups.test. 300 IN A 198.51.100.10\n", delvCase{wantValue: "198.51.100.10"}); err != nil {
		t.Fatalf("positive delv: %v", err)
	}
	if err := judgeDelvOutput("; fully validated\n;-$NXDOMAIN\n", delvCase{wantNXDomain: true}); err != nil {
		t.Fatalf("nxdomain delv: %v", err)
	}
	if err := judgeDelvOutput("; fully validated\n;-$NXRRSET\n", delvCase{wantNoData: true}); err != nil {
		t.Fatalf("nodata delv: %v", err)
	}
	for _, bad := range []struct {
		said string
		tc   delvCase
	}{
		{"; unsigned answer\n", delvCase{wantValue: "1.2.3.4"}},
		{"; fully validated\nwww 300 IN A 1.2.3.4\n", delvCase{wantNXDomain: true}},
		{"; fully validated\nwww 300 IN A 1.2.3.4\n", delvCase{wantNoData: true}},
		{"; fully validated\n;-$NXDOMAIN\n", delvCase{wantValue: "1.2.3.4"}},
		{"; fully validated\nwww 300 IN A 9.9.9.9\n", delvCase{wantValue: "1.2.3.4"}},
	} {
		if err := judgeDelvOutput(bad.said, bad.tc); err == nil {
			t.Errorf("expected judgeDelvOutput error for %+v", bad)
		}
	}

	// Exercise formatUnboundConfig & formatDelvAnchors & pickFreePort.
	anchors := map[string][]dsEntry{
		"z001.groups.test": {{Tag: 12345, Algorithm: 13, DigestType: 2, Digest: strings.Repeat("ab", 32)}},
		"z002.groups.test": {{Tag: 23456, Algorithm: 13, DigestType: 2, Digest: strings.Repeat("cd", 32)}},
	}
	cfg := formatUnboundConfig(5353, "127.0.0.1:2053", anchors)
	if !strings.Contains(cfg, "stub-addr: 127.0.0.1@2053") || !strings.Contains(cfg, "trust-anchor:") {
		t.Fatalf("unexpected unbound config:\n%s", cfg)
	}
	if port, err := pickFreePort(t.Context()); err != nil || port <= 0 {
		t.Fatalf("pickFreePort: port=%d err=%v", port, err)
	}

	// Mock unbound DNS server answering all 7 record checks with AD=1.
	ubAddr := startMockDNS(t, func(q dns.Question, _ bool) (dns.RCode, bool, []dns.Record) {
		name := strings.ToLower(q.Name.String())
		if strings.HasPrefix(name, "nonexistent.") {
			return dns.RCodeNXDomain, true, nil
		}
		if strings.HasPrefix(name, "www.") && q.Type == dns.TypeTXT {
			return dns.RCodeNoError, true, nil
		}
		switch {
		case strings.HasPrefix(name, "www.z001.groups.test.") && q.Type == dns.TypeA:
			return dns.RCodeNoError, true, []dns.Record{mustRR(t, name, dns.TypeA, stdWWWUpdated)}
		case strings.HasPrefix(name, "www.") && q.Type == dns.TypeA:
			return dns.RCodeNoError, true, []dns.Record{mustRR(t, name, dns.TypeA, stdWWWPostDet)}
		case strings.HasPrefix(name, "blog.") && q.Type == dns.TypeCNAME:
			return dns.RCodeNoError, true, []dns.Record{mustRR(t, name, dns.TypeCNAME, stdBlogTarget)}
		case strings.HasPrefix(name, "_dmarc.") && q.Type == dns.TypeTXT:
			z := strings.TrimSuffix(strings.TrimPrefix(name, "_dmarc."), ".")
			return dns.RCodeNoError, true, []dns.Record{mustRR(t, name, dns.TypeTXT, expectedDMARC(z))}
		case q.Type == dns.TypeMX:
			z := strings.TrimSuffix(name, ".")
			return dns.RCodeNoError, true, []dns.Record{mustRR(t, name, dns.TypeMX, expectedMX(z))}
		case q.Type == dns.TypeTXT:
			z := strings.TrimSuffix(name, ".")
			return dns.RCodeNoError, true, []dns.Record{mustRR(t, name, dns.TypeTXT, expectedSPF(z))}
		default:
			return dns.RCodeNXDomain, true, nil
		}
	})

	origExec := toolExec
	origUnbound := unboundRunner
	t.Cleanup(func() {
		toolExec = origExec
		unboundRunner = origUnbound
	})
	unboundRunner = func(_ context.Context, _, _ string, _ map[string][]dsEntry) (string, func(), error) {
		return ubAddr, func() {}, nil
	}
	toolExec = func(_ context.Context, _ string, args ...string) (string, error) {
		var qname, qtype string
		for i := range args {
			if args[i] == "-q" && i+1 < len(args) {
				qname = args[i+1]
			}
			if args[i] == "-t" && i+1 < len(args) {
				qtype = args[i+1]
			}
		}
		switch {
		case strings.HasPrefix(qname, "nonexistent."):
			return "; fully validated\n;-$NXDOMAIN\n", nil
		case strings.HasPrefix(qname, "www.") && qtype == "TXT":
			return "; fully validated\n;-$NXRRSET\n", nil
		case strings.HasPrefix(qname, "www.z001.groups.test."):
			return "; fully validated\n" + qname + " 300 IN A " + stdWWWUpdated + "\n", nil
		case strings.HasPrefix(qname, "www."):
			return "; fully validated\n" + qname + " 300 IN A " + stdWWWPostDet + "\n", nil
		case strings.HasPrefix(qname, "blog."):
			return "; fully validated\n" + qname + " 300 IN CNAME " + stdBlogTarget + "\n", nil
		case strings.HasPrefix(qname, "_dmarc."):
			z := strings.TrimSuffix(strings.TrimPrefix(qname, "_dmarc."), ".")
			return "; fully validated\n" + qname + " 300 IN TXT " + expectedDMARC(z) + "\n", nil
		case qtype == "MX":
			z := strings.TrimSuffix(qname, ".")
			return "; fully validated\n" + qname + " 300 IN MX " + expectedMX(z) + "\n", nil
		default:
			z := strings.TrimSuffix(qname, ".")
			return "; fully validated\n" + qname + " 300 IN TXT " + expectedSPF(z) + "\n", nil
		}
	}

	anchorsPath := filepath.Join(t.TempDir(), "anchors.json")
	rawAnchors, err := json.Marshal(anchorsFile{Zones: anchors})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorsPath, rawAnchors, 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runMain(t.Context(), []string{
		"validate-dnssec", "-nodes", "127.0.0.1:2053", "-anchors", anchorsPath,
		"-want-www", stdWWWPostDet, "-detached", "z001.groups.test", "-detached-www", stdWWWUpdated,
	}, &out); err != nil {
		t.Fatalf("validate-dnssec mock failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "validate-dnssec]: passed") {
		t.Fatalf("unexpected validate output: %s", out.String())
	}
}

func TestScenariosEndToEndAgainstMockCluster(t *testing.T) {
	origHold := probeHoldAfterDetach
	probeHoldAfterDetach = 60 * time.Millisecond
	t.Cleanup(func() { probeHoldAfterDetach = origHold })

	var (
		mu             sync.Mutex
		stdWWW         = stdWWWInitial
		z001Detached   = false
		z001WWW        = stdWWWInitial
		z004Override   = ""
		soaSerial      = uint32(100)
		precGroups     = []string{"g1", "g2"}
		precZoneTXT    = ""
		precOverride   = false
		promoCommitted = false
		rateLimitOnce  = true
	)

	// Authoritative mock DNS server reflecting live mock API state.
	dnsAddr := startMockDNS(t, func(q dns.Question, do bool) (dns.RCode, bool, []dns.Record) {
		mu.Lock()
		defer mu.Unlock()
		name := strings.ToLower(q.Name.String())
		zone := strings.TrimSuffix(name, ".")
		var out []dns.Record
		addSig := func(z string) {
			if do && (z == "z001.groups.test" || z == "z002.groups.test" || z == "z003.groups.test" || z == "z004.groups.test") {
				out = append(out, dummyRRSIG(name))
			}
		}

		// Handle SOA serial queries for scale zones.
		if q.Type == dns.TypeSOA && strings.HasSuffix(zone, ".groups.test") {
			out = append(out, mustRR(t, name, dns.TypeSOA, fmt.Sprintf("ns1.groups.test. hostmaster.groups.test. %d 3600 600 86400 300", soaSerial)))
			return dns.RCodeNoError, false, out
		}

		// Tenant CNAME isolation zones.
		if name == "promo.tenant-a.example." && q.Type == dns.TypeCNAME && promoCommitted {
			return dns.RCodeNoError, false, []dns.Record{mustRR(t, name, dns.TypeCNAME, "campaign.cdn.example.")}
		}
		if name == "promo.tenant-b.example." && q.Type == dns.TypeA {
			return dns.RCodeNoError, false, []dns.Record{mustRR(t, name, dns.TypeA, "192.0.2.55")}
		}

		// Precedence zone prec.groups.test.
		if name == "app.prec.groups.test." && q.Type == dns.TypeA {
			ip := "198.51.100.1"
			if len(precGroups) > 0 && precGroups[0] == "g2" {
				ip = "198.51.100.2"
			}
			return dns.RCodeNoError, false, []dns.Record{mustRR(t, name, dns.TypeA, ip)}
		}
		if name == "onlyg2.prec.groups.test." && q.Type == dns.TypeA {
			return dns.RCodeNoError, false, []dns.Record{mustRR(t, name, dns.TypeA, "198.51.100.22")}
		}
		if name == "tplonly.prec.groups.test." && q.Type == dns.TypeA {
			return dns.RCodeNoError, false, []dns.Record{mustRR(t, name, dns.TypeA, "192.0.2.200")}
		}
		if name == "prec.groups.test." && q.Type == dns.TypeTXT {
			if precOverride && precZoneTXT != "" {
				return dns.RCodeNoError, false, []dns.Record{mustRR(t, name, dns.TypeTXT, precZoneTXT)}
			}
			txts := []string{`"shared-dedup"`, `"spf-g1"`, `"verif-g2"`}
			if precZoneTXT != "" {
				txts = append(txts, precZoneTXT)
			}
			for _, v := range txts {
				out = append(out, mustRR(t, name, dns.TypeTXT, v))
			}
			return dns.RCodeNoError, false, out
		}

		// Scale zones z001..z004.groups.test.
		switch {
		case strings.HasPrefix(name, "www.") && q.Type == dns.TypeA:
			z := strings.TrimSuffix(strings.TrimPrefix(name, "www."), ".")
			ip := stdWWW
			if z == "z001.groups.test" && z001Detached {
				ip = z001WWW
			}
			if z == "z004.groups.test" && z004Override != "" {
				ip = z004Override
			}
			out = append(out, mustRR(t, name, dns.TypeA, ip))
			addSig(z)
		case strings.HasPrefix(name, "blog.") && q.Type == dns.TypeCNAME:
			z := strings.TrimSuffix(strings.TrimPrefix(name, "blog."), ".")
			out = append(out, mustRR(t, name, dns.TypeCNAME, stdBlogTarget))
			addSig(z)
		case strings.HasPrefix(name, "_dmarc.") && q.Type == dns.TypeTXT:
			z := strings.TrimSuffix(strings.TrimPrefix(name, "_dmarc."), ".")
			out = append(out, mustRR(t, name, dns.TypeTXT, expectedDMARC(z)))
			addSig(z)
		case q.Type == dns.TypeMX:
			out = append(out, mustRR(t, name, dns.TypeMX, expectedMX(zone)))
			addSig(zone)
		case q.Type == dns.TypeTXT:
			out = append(out, mustRR(t, name, dns.TypeTXT, expectedSPF(zone)))
			addSig(zone)
		default:
			return dns.RCodeNXDomain, false, nil
		}
		return dns.RCodeNoError, false, out
	})

	// Mock HTTPS API server implementing all endpoints called by scenarios A-D.
	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		// Exercise 429 retry path once on GET /servers.
		if r.URL.Path == "/api/v1/servers" && rateLimitOnce {
			rateLimitOnce = false
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}

		user := "admin"
		if ck, err := r.Cookie(sessionCookieName); err == nil {
			user = ck.Value
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			http.SetCookie(w, &http.Cookie{
				Name:     sessionCookieName,
				Value:    body["username"],
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password":
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers":
			_, _ = io.WriteString(w, `{"items":[{"name":"ns1.groups.test","self":true,"connected":true},{"name":"ns2.groups.test","self":false,"connected":true}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/users":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPut && (strings.Contains(r.URL.Path, "/permissions/") || strings.Contains(r.URL.Path, "/group-permissions/")):
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/record-groups":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/record-groups/") && strings.HasSuffix(r.URL.Path, "/rrsets"):
			_, _ = io.WriteString(w, `{"items":[{"name":"www","type":"A","version":"v1"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/record-groups/shared-promo/zones":
			switch user {
			case "bob":
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"code":"not_found"}`)
			case "alice":
				_, _ = io.WriteString(w, `{"items":[{"zone":"tenant-a.example","position":0}]}`)
			default:
				_, _ = io.WriteString(w, `{"items":[{"zone":"tenant-a.example","position":0},{"zone":"tenant-b.example","position":0}]}`)
			}
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/record-groups/shared-promo":
			w.Header().Set("ETag", `"gv1"`)
			_, _ = io.WriteString(w, `{"name":"shared-promo","version":"gv1"}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/record-groups/shared-promo":
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"code":"group_in_use"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/batches"):
			if user == "alice" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"code":"forbidden"}`)
				return
			}
			dry := r.URL.Query().Get("dry_run") == "true"
			if strings.Contains(r.URL.Path, "shared-promo") {
				if dry {
					_, _ = io.WriteString(w, `{"batch":null,"impacted_zones_count":2,"impacted_zones":[{"zone":"tenant-a.example","warnings":[]},{"zone":"tenant-b.example","warnings":[{"code":"cname_conflict_suppressed","owner":"promo","type":"CNAME","source_group":"shared-promo"}]}]}`)
					return
				}
				promoCommitted = true
				_, _ = io.WriteString(w, `{"batch":"b-promo"}`)
				return
			}
			var body struct {
				Changes []struct {
					Name    string   `json:"name"`
					Type    string   `json:"type"`
					Records []string `json:"records"`
				} `json:"changes"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if strings.Contains(r.URL.Path, stdGroupName) {
				for _, ch := range body.Changes {
					if ch.Name == "www" && ch.Type == "A" && len(ch.Records) > 0 {
						stdWWW = ch.Records[0]
						if !z001Detached {
							z001WWW = stdWWW
						}
						soaSerial++
					}
				}
			}
			_, _ = io.WriteString(w, `{"batch":"b1"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/attach"):
			_, _ = io.WriteString(w, `{"batch":"ba1"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/detach"):
			z001Detached = true
			z001WWW = stdWWW
			_, _ = io.WriteString(w, `{"batch":"bd1","materialized":true}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
			w.Header().Set("ETag", `"dv1"`)
			_, _ = io.WriteString(w, `{"state":"off"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/enable"):
			w.Header().Set("ETag", `"dv2"`)
			_, _ = io.WriteString(w, `{"ds":[{"key_tag":1001,"algorithm":13,"digest_type":2,"digest":"`+strings.Repeat("aa", 32)+`"}]}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/set-denial"):
			_, _ = io.WriteString(w, `{"ds":[{"key_tag":1001,"algorithm":13,"digest_type":2,"digest":"`+strings.Repeat("aa", 32)+`"}]}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrsets"):
			if r.URL.Query().Get("include_inherited") == "true" {
				_, _ = io.WriteString(w, `{"items":[{"name":"www","type":"A","origin":"zone","records":["203.0.113.99"]},{"name":"www","type":"A","origin":"group","source_group":"std-site-01","overridden":true,"records":["198.51.100.20"]}]}`)
				return
			}
			_, _ = io.WriteString(w, `{"items":[{"name":"www","type":"A"},{"name":"@","type":"MX"},{"name":"blog","type":"CNAME"},{"name":"@","type":"TXT"},{"name":"_dmarc","type":"TXT"}]}`)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/"):
			var body struct {
				Records        []string `json:"records"`
				OverrideGroups bool     `json:"override_groups"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if strings.Contains(r.URL.Path, "/z004.groups.test/rrsets/www/A") && len(body.Records) > 0 {
				z004Override = body.Records[0]
			}
			if strings.Contains(r.URL.Path, "/prec.groups.test/rrsets/@/TXT") && len(body.Records) > 0 {
				precZoneTXT = body.Records[0]
				precOverride = body.OverrideGroups
			}
			w.Header().Set("ETag", `"rv1"`)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"version":"rv1"}`)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/rrsets/"):
			if strings.Contains(r.URL.Path, "/z004.groups.test/rrsets/www/A") {
				z004Override = ""
			}
			if strings.Contains(r.URL.Path, "/prec.groups.test/rrsets/@/TXT") {
				precZoneTXT = ""
				precOverride = false
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/options"):
			var body struct {
				RecordGroups []string `json:"record_groups"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.RecordGroups) > 0 {
				precGroups = body.RecordGroups
			}
			w.Header().Set("ETag", `"zv2"`)
			_, _ = io.WriteString(w, `{"version":"zv2"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/zones/"):
			z := strings.TrimPrefix(r.URL.Path, "/api/v1/zones/")
			if user == "alice" && z == "tenant-b.example" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"code":"not_found"}`)
				return
			}
			w.Header().Set("ETag", `"zv1"`)
			if z == "tenant-b.example" {
				_, _ = io.WriteString(w, `{"name":"tenant-b.example","version":"zv1","record_groups":["shared-promo"],"group_warnings":[{"code":"cname_conflict_suppressed","owner":"promo","type":"CNAME","source_group":"shared-promo"}]}`)
				return
			}
			if z == "z001.groups.test" && z001Detached {
				_, _ = io.WriteString(w, `{"name":"z001.groups.test","version":"zv1","record_groups":[]}`)
				return
			}
			if err := json.NewEncoder(w).Encode(struct {
				Name         string   `json:"name"`
				Version      string   `json:"version"`
				RecordGroups []string `json:"record_groups"`
			}{
				Name:         z,
				Version:      "zv1",
				RecordGroups: []string{"std-site-01"},
			}); err != nil {
				t.Errorf("encode zone view: %v", err)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	work := t.TempDir()
	anchorsPath := filepath.Join(work, "anchors.json")
	serialsPath := filepath.Join(work, "serials.json")
	nodes := dnsAddr + "," + dnsAddr

	var out bytes.Buffer
	if err := runMain(t.Context(), []string{
		"setup-scale", "-url", apiSrv.URL, "-nodes", nodes,
		"-boot-pass", "BootPass1!", "-perm-pass", "PermPass1!",
		"-zones", "4", "-signed", "4",
		"-anchors", anchorsPath, "-serials", serialsPath,
	}, &out); err != nil {
		t.Fatalf("setup-scale: %v\n%s", err, out.String())
	}

	if err := runMain(t.Context(), []string{
		"propagate-edit", "-url", apiSrv.URL, "-nodes", nodes,
		"-perm-pass", "PermPass1!", "-zones", "4", "-signed", "4",
		"-serials", serialsPath, "-new-ip", stdWWWUpdated,
	}, &out); err != nil {
		t.Fatalf("propagate-edit: %v\n%s", err, out.String())
	}

	if err := runMain(t.Context(), []string{
		"precedence", "-url", apiSrv.URL, "-nodes", nodes,
		"-perm-pass", "PermPass1!", "-zones", "4",
	}, &out); err != nil {
		t.Fatalf("precedence: %v\n%s", err, out.String())
	}

	if err := runMain(t.Context(), []string{
		"cname-isolation", "-url", apiSrv.URL, "-nodes", nodes,
		"-perm-pass", "PermPass1!",
	}, &out); err != nil {
		t.Fatalf("cname-isolation: %v\n%s", err, out.String())
	}

	if err := runMain(t.Context(), []string{
		"detach-materialize", "-url", apiSrv.URL, "-nodes", nodes,
		"-perm-pass", "PermPass1!", "-zones", "4", "-signed", "4",
	}, &out); err != nil {
		t.Fatalf("detach-materialize: %v\n%s", err, out.String())
	}
}

func TestCommonDNSAndErrorBranches(t *testing.T) {
	// Start a mock DNS server and test UDP + TCP exchange, SOA serial, waitDNSExact timeout, and assertUnboundValidated errors.
	addr := startMockDNS(t, func(q dns.Question, _ bool) (dns.RCode, bool, []dns.Record) {
		switch q.Type {
		case dns.TypeA:
			return dns.RCodeNoError, false, []dns.Record{mustRR(t, q.Name.String(), dns.TypeA, "192.0.2.9")}
		case dns.TypeSOA:
			return dns.RCodeNoError, true, []dns.Record{mustRR(t, q.Name.String(), dns.TypeSOA, "ns1.test. admin.test. 42 3600 600 86400 300")}
		default:
			return dns.RCodeNXDomain, true, nil
		}
	})

	wire, err := buildDNSQuery(0x1111, "www.example.test.", dns.TypeA, true)
	if err != nil {
		t.Fatal(err)
	}
	repTCP, err := exchangeDNS(t.Context(), "tcp", addr, wire)
	if err != nil || repTCP.Header.RCode != dns.RCodeNoError {
		t.Fatalf("exchangeDNS tcp: rep=%+v err=%v", repTCP, err)
	}
	ser, err := querySOASerial(t.Context(), addr, "example.test")
	if err != nil || ser != 42 {
		t.Fatalf("querySOASerial: got %d err=%v, want 42", ser, err)
	}

	// waitDNSExact timeout when value doesn't match or RRSIG missing.
	if err := waitDNSExact(t.Context(), addr, "www.example.test.", dns.TypeA, []string{"192.0.2.88"}, false, 150*time.Millisecond); err == nil {
		t.Error("expected waitDNSExact mismatch timeout")
	}
	if err := waitDNSExact(t.Context(), addr, "www.example.test.", dns.TypeA, []string{"192.0.2.9"}, true, 150*time.Millisecond); err == nil {
		t.Error("expected waitDNSExact missing RRSIG timeout")
	}

	// assertUnboundValidated error cases: AD=0, wrong rcode, wrong value, non-empty wantNone.
	if err := assertUnboundValidated(t.Context(), addr, 1, "www.example.test.", dns.TypeA, dns.RCodeNoError, "192.0.2.9", false); err == nil || !strings.Contains(err.Error(), "AD=0") {
		t.Errorf("expected AD=0 error, got %v", err)
	}
	if err := assertUnboundValidated(t.Context(), addr, 2, "example.test.", dns.TypeSOA, dns.RCodeNXDomain, "", false); err == nil || !strings.Contains(err.Error(), "rcode=") {
		t.Errorf("expected rcode mismatch, got %v", err)
	}
	if err := assertUnboundValidated(t.Context(), addr, 3, "example.test.", dns.TypeSOA, dns.RCodeNoError, "", true); err == nil || !strings.Contains(err.Error(), "expected empty") {
		t.Errorf("expected non-empty wantNone error, got %v", err)
	}
	if err := assertUnboundValidated(t.Context(), addr, 4, "example.test.", dns.TypeSOA, dns.RCodeNoError, "missing-val", false); err == nil || !strings.Contains(err.Error(), "values=") {
		t.Errorf("expected value mismatch error, got %v", err)
	}

	// startLocalUnbound error branch (invalid dnsAddr).
	if _, _, err := startLocalUnbound(t.Context(), t.TempDir(), "not-a-host-port", nil); err == nil {
		t.Error("expected startLocalUnbound split error")
	}

	// apiClient signIn & bearer token error branches.
	errSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer tok1" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"code":"unauthorized"}`)
	}))
	defer errSrv.Close()
	cli := newAPIClient(2 * time.Second)
	if _, err := cli.signIn(t.Context(), errSrv.URL, "admin", "bad"); err == nil {
		t.Error("expected signIn 401 error")
	}
	if code, _, _, err := cli.doJSON(t.Context(), http.MethodGet, errSrv.URL+"/x", "", "tok1", nil, nil); err != nil || code != http.StatusOK {
		t.Errorf("bearer doJSON: code=%d err=%v", code, err)
	}

	// Scenario error branches: invalid zone counts, missing files, bad anchors, non-advancing serial.
	if err := runSetupScale(t.Context(), setupScaleOptions{totalZones: 1, signedZones: 2}, io.Discard); err == nil {
		t.Error("expected invalid zone count error")
	}
	if err := validateDNSSEC(t.Context(), validateDNSSECOptions{nodes: []string{addr}, anchorsPath: filepath.Join(t.TempDir(), "missing.json"), wantWWW: "1.2.3.4"}, io.Discard); err == nil {
		t.Error("expected missing anchors error")
	}
	emptyAnchors := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(emptyAnchors, []byte(`{"zones":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateDNSSEC(t.Context(), validateDNSSECOptions{nodes: []string{addr}, anchorsPath: emptyAnchors, wantWWW: "1.2.3.4"}, io.Discard); err == nil {
		t.Error("expected empty anchors error")
	}
	if err := waitPeersSynchronized(t.Context(), cli, errSrv.URL, "", 2, 150*time.Millisecond); err == nil {
		t.Error("expected waitPeersSynchronized timeout error")
	}
}
