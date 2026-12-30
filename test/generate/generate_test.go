package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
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
)

func makeTestDNSKEYAndDS(t *testing.T, zone string, alg uint8) (dnskeyText string, ds dsEntry) {
	t.Helper()
	priv, err := dnssec.GenerateKeyWithAlgorithm(alg, 0)
	if err != nil {
		t.Fatalf("generate dnssec key alg %d: %v", alg, err)
	}
	pubWire := priv.Public().AppendData(nil)
	dnskeyText = string(dns.AppendData(nil, dns.TypeDNSKEY, pubWire))
	ds, err = deriveDSFromDNSKEY(zone, dnskeyText)
	if err != nil {
		t.Fatalf("deriveDSFromDNSKEY: %v", err)
	}
	return dnskeyText, ds
}

func startMockUDPServer(t *testing.T, handler func(q dns.Message) ([]byte, error)) string {
	t.Helper()
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			var q dns.Message
			if uerr := q.Unpack(buf[:n]); uerr != nil {
				continue
			}
			resp, herr := handler(q)
			if herr != nil || len(resp) == 0 {
				continue
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func startMockDualDNSServer(t *testing.T, udpHandler func(q dns.Message) ([]byte, error), axfrHandler func(zone string) [][]byte) string {
	t.Helper()
	var pc net.PacketConn
	var ln net.Listener
	var err error
	var lc net.ListenConfig
	for range 32 {
		pc, err = lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		ln, err = lc.Listen(t.Context(), "tcp", pc.LocalAddr().String())
		if err != nil {
			_ = pc.Close()
			continue
		}
		break
	}
	if pc == nil || ln == nil {
		t.Fatalf("could not bind matching UDP+TCP mock DNS port: %v", err)
	}
	t.Cleanup(func() {
		_ = pc.Close()
		_ = ln.Close()
	})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			var q dns.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			if resp, herr := udpHandler(q); herr == nil && len(resp) > 0 {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var lb [2]byte
				if _, rerr := io.ReadFull(c, lb[:]); rerr != nil {
					return
				}
				raw := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, rerr := io.ReadFull(c, raw); rerr != nil {
					return
				}
				var q dns.Message
				if q.Unpack(raw) != nil {
					return
				}
				if q.Question.Type == dns.TypeAXFR && axfrHandler != nil {
					frames := axfrHandler(strings.ToLower(q.Question.Name.String()))
					for _, f := range frames {
						var fl [2]byte
						binary.BigEndian.PutUint16(fl[:], uint16(len(f)&0xffff))
						_, _ = c.Write(fl[:])
						_, _ = c.Write(f)
					}
					return
				}
				if resp, herr := udpHandler(q); herr == nil && len(resp) > 0 {
					var fl [2]byte
					binary.BigEndian.PutUint16(fl[:], uint16(len(resp)&0xffff))
					_, _ = c.Write(fl[:])
					_, _ = c.Write(resp)
				}
			}(conn)
		}
	}()
	return pc.LocalAddr().String()
}

func buildMockReply(q dns.Message, rcode dns.RCode, ad bool, ans []dns.Record, auth []dns.Record, ede *uint16) ([]byte, error) {
	buf := make([]byte, 8192)
	var b dns.Builder
	b.Reset(buf, dns.Header{
		ID:            q.Header.ID,
		Response:      true,
		Authoritative: true,
		AuthenticData: ad,
		RCode:         rcode,
	})
	if q.HasEDNS || ede != nil {
		edns := dns.EDNS{UDPSize: 1232, DO: true}
		if ede != nil {
			var optData [2]byte
			binary.BigEndian.PutUint16(optData[:], *ede)
			edns.Options = append(edns.Options, 0, 15, 0, 2, optData[0], optData[1])
		}
		if err := b.SetEDNS(edns); err != nil {
			return nil, err
		}
	}
	if err := b.AddQuestion(q.Question); err != nil {
		return nil, err
	}
	for _, rr := range ans {
		if err := b.AddRecord(dns.SectionAnswer, rr); err != nil {
			return nil, err
		}
	}
	for _, rr := range auth {
		if err := b.AddRecord(dns.SectionAuthority, rr); err != nil {
			return nil, err
		}
	}
	wire, err := b.Finish()
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), wire...), nil
}

func mustRR(t *testing.T, owner string, typ dns.Type, ttl uint32, text string) dns.Record {
	t.Helper()
	n, err := dns.ParseName(owner)
	if err != nil {
		t.Fatalf("parse name %q: %v", owner, err)
	}
	data, err := dns.ParseData(typ, text, n)
	if err != nil {
		t.Fatalf("parse data %s %q: %v", typ, text, err)
	}
	return dns.Record{Name: n, Type: typ, Class: dns.ClassIN, TTL: ttl, Data: data}
}

func fakeRRSIGRecord(owner string, covered dns.Type, alg uint8, tag uint16) dns.Record {
	n, _ := dns.ParseName(owner)
	rdata := make([]byte, 18+1+4)
	binary.BigEndian.PutUint16(rdata[0:2], uint16(covered))
	rdata[2] = alg
	rdata[3] = 2
	binary.BigEndian.PutUint32(rdata[4:8], 300)
	binary.BigEndian.PutUint32(rdata[8:12], 1900000000)
	binary.BigEndian.PutUint32(rdata[12:16], 1700000000)
	binary.BigEndian.PutUint16(rdata[16:18], tag)
	rdata[18] = 0 // root signer name wire
	return dns.Record{Name: n, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, Data: rdata}
}

func fakeDNSKEYRecord(owner string, alg uint8) dns.Record {
	n, _ := dns.ParseName(owner)
	rdata := []byte{0x01, 0x01, 0x03, alg, 0x01, 0x02, 0x03, 0x04}
	return dns.Record{Name: n, Type: dns.TypeDNSKEY, Class: dns.ClassIN, TTL: 300, Data: rdata}
}

func newTestTLSServer(t *testing.T, pkiDir string, handler http.Handler) *httptest.Server {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(pkiDir, "server.crt"), filepath.Join(pkiDir, "server.key"))
	if err != nil {
		t.Fatalf("load test server cert: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestPKIStateCanariesAndSecretScanner(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := runMain(context.Background(), []string{"cert", "-dir", dir, "-hosts", "localhost,127.0.0.1"}, &out); err != nil {
		t.Fatalf("cmdCert: %v", err)
	}
	if !strings.Contains(out.String(), "generated test PKI") {
		t.Fatalf("unexpected cert output: %q", out.String())
	}
	if _, err := newHTTPClient(filepath.Join(dir, "ca.crt"), 5*time.Second); err != nil {
		t.Fatalf("newHTTPClient: %v", err)
	}
	if _, err := newHTTPClient(filepath.Join(dir, "missing.crt"), 5*time.Second); err == nil {
		t.Fatal("expected error for missing CA")
	}

	// CanaryBook & state round-trip
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	cb := newCanaryBook()
	cb.add("short", "1234")
	cb.add("token", strings.Repeat("t", 16))
	cb.addPEM("ec_key", privPEM)
	snap := cb.snapshot()
	if _, ok := snap["short"]; ok {
		t.Fatal("short canary should be skipped")
	}
	if len(snap) < 3 {
		t.Fatalf("expected >=3 canaries, got %d", len(snap))
	}

	statePath := filepath.Join(dir, "state.json")
	if err := saveState(statePath, &suiteState{AdminToken: strings.Repeat("a", 16), Canaries: snap}); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	loaded, err := loadState(statePath)
	if err != nil || loaded.AdminToken != strings.Repeat("a", 16) {
		t.Fatalf("loadState: err=%v loaded=%+v", err, loaded)
	}

	// Secret file forms (hex key + PEM)
	hexKeyPath := filepath.Join(dir, "master.key")
	hexVal := strings.Repeat("ab", 32)
	if err := os.WriteFile(hexKeyPath, []byte(hexVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	forms, err := loadSecretFileForms("mk", hexKeyPath)
	if err != nil || forms["mk_text"] != hexVal || forms["mk_raw_b64"] == "" {
		t.Fatalf("loadSecretFileForms hex: err=%v forms=%v", err, forms)
	}
	pemPath := filepath.Join(dir, "k.pem")
	if err := os.WriteFile(pemPath, []byte(privPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	pemForms, err := loadSecretFileForms("pem", pemPath)
	if err != nil || len(pemForms) < 3 {
		t.Fatalf("loadSecretFileForms pem: err=%v len=%d", err, len(pemForms))
	}

	// Clean scan via CLI
	logDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "ns1.log"), []byte("normal log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GEN_SECRET_TEST", strings.Repeat("z", 20))
	out.Reset()
	if err := runMain(context.Background(), []string{
		"scan-secrets",
		"-state", statePath,
		"-dir", logDir,
		"-secret-file", "mk=" + hexKeyPath,
	}, &out); err != nil {
		t.Fatalf("cmdScanSecrets clean: %v", err)
	}
	if !strings.Contains(out.String(), "0 leaks") {
		t.Fatalf("unexpected scan output: %q", out.String())
	}

	// Leak detection MUST fail
	if err := os.WriteFile(filepath.Join(logDir, "leak.log"), []byte("oops "+hexVal+" leaked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := scanLogsForSecrets([]string{logDir}, forms); err == nil || !strings.Contains(err.Error(), "SECRET LEAK DETECTED") {
		t.Fatalf("expected SECRET LEAK DETECTED, got %v", err)
	}
	// Empty dir fails
	if _, err := scanLogsForSecrets([]string{t.TempDir()}, forms); err == nil {
		t.Fatal("expected error when 0 log files scanned")
	}
}

func TestProcMemAndMetricsAndWireHelpers(t *testing.T) {
	// checkProcMem
	tmp := t.TempDir()
	memFile := filepath.Join(tmp, "memory.peak")
	origPaths := cgroupMemPaths
	t.Cleanup(func() { cgroupMemPaths = origPaths })
	cgroupMemPaths = []string{filepath.Join(tmp, "missing"), memFile}

	if err := os.WriteFile(memFile, []byte("67108864\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runMain(context.Background(), []string{"proc-mem", "-label", "ns1", "-max-mib", "256"}, &out); err != nil {
		t.Fatalf("proc-mem ok: %v", err)
	}
	if !strings.Contains(out.String(), "64.0 MiB <= 256 MiB") {
		t.Fatalf("unexpected proc-mem output: %q", out.String())
	}
	if err := checkProcMem("ns1", 32, &out); err == nil {
		t.Fatal("expected over-limit error")
	}
	if err := os.WriteFile(memFile, []byte("notanint\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkProcMem("ns1", 256, &out); err == nil {
		t.Fatal("expected parse error")
	}
	cgroupMemPaths = []string{filepath.Join(tmp, "nonexistent")}
	if err := checkProcMem("ns1", 256, &out); err == nil {
		t.Fatal("expected not-found error")
	}

	// Prometheus metrics parsing
	mBefore := strings.Join([]string{
		"# comment",
		`udns_dns_answer_seconds_bucket{transport="udp",le="0.0005"} 10`,
		`udns_dns_answer_seconds_bucket{transport="udp",le="0.005"} 10`,
		`udns_dns_answer_seconds_bucket{transport="udp",le="+Inf"} 10`,
		`udns_dns_answer_seconds_count{transport="udp"} 10`,
		`udns_dnssec_dynamic_limited_total 2`,
	}, "\n")
	mAfter := strings.Join([]string{
		`udns_dns_answer_seconds_bucket{transport="udp",le="0.0005"} 105`,
		`udns_dns_answer_seconds_bucket{transport="udp",le="0.005"} 110`,
		`udns_dns_answer_seconds_bucket{transport="udp",le="+Inf"} 110`,
		`udns_dns_answer_seconds_count{transport="udp"} 110`,
		`udns_dnssec_dynamic_limited_total 52`,
	}, "\n")
	if v := parseMetricCounter(mAfter, "udns_dnssec_dynamic_limited_total"); v != 52 {
		t.Fatalf("parseMetricCounter=%v want 52", v)
	}
	if v := parseMetricCounter(mAfter, "missing_metric"); v != 0 {
		t.Fatalf("missing metric=%v want 0", v)
	}
	hb, err := parseDNSHistogram(mBefore, "udp")
	if err != nil {
		t.Fatal(err)
	}
	ha, err := parseDNSHistogram(mAfter, "udp")
	if err != nil {
		t.Fatal(err)
	}
	tot, p99, under5 := histogramDeltaP99MS(hb, ha)
	if tot != 100 || under5 != 1.0 || p99 > 5.0 {
		t.Fatalf("histogramDeltaP99MS tot=%d p99=%v under5=%v", tot, p99, under5)
	}

	// IPv6 helpers
	ip := netip.MustParseAddr("2001:db8:abcd:1:dead:beef:cafe:1234")
	if got := ipv6Hex32(ip); got != "20010db8abcd0001deadbeefcafe1234" {
		t.Fatalf("ipv6Hex32=%q", got)
	}
	if got := ipv6ReverseFQDN(ip); !strings.HasSuffix(got, ".1.0.0.0.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa.") {
		t.Fatalf("ipv6ReverseFQDN=%q", got)
	}

	// DNS wire + EDE + RRSIG + DNSKEY + AXFR
	ede0 := uint16(0)
	dnsAddr := startMockDualDNSServer(t, func(q dns.Message) ([]byte, error) {
		switch q.Question.Type {
		case dns.TypeDNSKEY:
			return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{fakeDNSKEYRecord("ex.test.", 13)}, nil, nil)
		case dns.TypeTXT:
			return buildMockReply(q, dns.RCodeServFail, false, nil, nil, &ede0)
		default:
			ans := []dns.Record{
				mustRR(t, q.Question.Name.String(), dns.TypeA, 300, "192.0.2.10"),
				fakeRRSIGRecord(q.Question.Name.String(), dns.TypeA, 13, 1234),
			}
			return buildMockReply(q, dns.RCodeNoError, true, ans, nil, nil)
		}
	}, func(zone string) [][]byte {
		soa := mustRR(t, zone, dns.TypeSOA, 300, "ns1."+zone+" hostmaster."+zone+" 1 3600 600 86400 300")
		a := mustRR(t, "h1."+zone, dns.TypeA, 300, "192.0.2.1")
		q := dns.Message{Header: dns.Header{ID: 1}, Question: dns.Question{Name: soa.Name, Type: dns.TypeAXFR, Class: dns.ClassIN}}
		f1, _ := buildMockReply(q, dns.RCodeNoError, false, []dns.Record{soa, a}, nil, nil)
		f2, _ := buildMockReply(q, dns.RCodeNoError, false, []dns.Record{soa}, nil, nil)
		return [][]byte{f1, f2}
	})

	ctx := context.Background()
	rep, err := queryDNS(ctx, dnsAddr, "a.ex.test.", dns.TypeA, true)
	if err != nil {
		t.Fatalf("queryDNS: %v", err)
	}
	vals, hasSig := extractAnswerValues(&rep, dns.TypeA)
	if !hasSig || len(vals) != 1 || vals[0] != "192.0.2.10" {
		t.Fatalf("extractAnswerValues: vals=%v hasSig=%v", vals, hasSig)
	}
	meta := extractRRSIGMeta(&rep, dns.SectionAnswer)
	if len(meta) != 1 || meta[0].Algorithm != 13 || meta[0].KeyTag != 1234 {
		t.Fatalf("extractRRSIGMeta: %+v", meta)
	}
	sfRep, err := queryDNS(ctx, dnsAddr, "sf.ex.test.", dns.TypeTXT, true)
	if err != nil || sfRep.Header.RCode != dns.RCodeServFail || !hasEDE(&sfRep, 0) || hasEDE(&sfRep, 99) {
		t.Fatalf("EDE check failed: err=%v rcode=%s", err, sfRep.Header.RCode)
	}
	dkRep, err := queryDNS(ctx, dnsAddr, "ex.test.", dns.TypeDNSKEY, true)
	if err != nil || len(extractDNSKEYAlgorithms(&dkRep)) != 1 || extractDNSKEYAlgorithms(&dkRep)[0] != 13 {
		t.Fatalf("DNSKEY algorithms check failed: err=%v", err)
	}
	axfrRecs, err := pullAXFR(ctx, dnsAddr, "ex.test.")
	if err != nil || len(axfrRecs) != 3 {
		t.Fatalf("pullAXFR: err=%v len=%d", err, len(axfrRecs))
	}
}

func TestValidateHelpersAndMockedDNSSEC(t *testing.T) {
	// parseCheckzoneDump
	dump := strings.Join([]string{
		"; comment",
		"zone bind-parity.example/IN: loaded serial 1",
		"bind-parity.example. 3600 IN SOA ns1.bind-parity.example. hostmaster.bind-parity.example. 1 3600 600 86400 300",
		"bind-parity.example. 3600 IN NS ns1.bind-parity.example.",
		`dec-0015.bind-parity.example. 300 IN A 192.0.2.20`,
		`hex-000a.bind-parity.example. 300 IN TXT "x=000a with spaces"`,
		"OK",
	}, "\n")
	recs, err := parseCheckzoneDump("bind-parity.example.", dump)
	if err != nil || len(recs) != 2 {
		t.Fatalf("parseCheckzoneDump: err=%v recs=%+v", err, recs)
	}
	if recs[1].Data != `"x=000a with spaces"` {
		t.Fatalf("TXT spaces lost: %q", recs[1].Data)
	}
	if _, err := parseCheckzoneDump("bind-parity.example.", "OK\n"); err == nil {
		t.Fatal("expected error for 0 non-apex records")
	}

	// judgeDelvOutput
	posTC := dnssecCheckCase{WantValue: "192.0.2.10"}
	if err := judgeDelvOutput("; fully validated\nhost.ex. 300 IN A 192.0.2.10\n", posTC); err != nil {
		t.Fatalf("judgeDelvOutput positive: %v", err)
	}
	if err := judgeDelvOutput("; unsigned answer\nhost.ex. 300 IN A 192.0.2.10\n", posTC); err == nil {
		t.Fatal("expected error on unsigned answer")
	}
	if err := judgeDelvOutput("; fully validated\n;-$NXDOMAIN\n", posTC); err == nil {
		t.Fatal("expected error when positive case gets NXDOMAIN")
	}
	if err := judgeDelvOutput("; fully validated\nhost.ex. 300 IN A 192.0.2.99\n", posTC); err == nil {
		t.Fatal("expected error when value mismatches")
	}
	if err := judgeDelvOutput("; fully validated\n;-$NXDOMAIN\n", dnssecCheckCase{WantNXDomain: true}); err != nil {
		t.Fatalf("judgeDelvOutput NXDOMAIN: %v", err)
	}
	if err := judgeDelvOutput("; fully validated\n;-$NXRRSET\n", dnssecCheckCase{WantNoData: true}); err != nil {
		t.Fatalf("judgeDelvOutput NODATA: %v", err)
	}

	// formatDelvAnchors & formatUnboundConfig
	anchors := map[string][]dsEntry{
		"ex.test": {{Tag: 1234, Algorithm: 13, DigestType: 2, Digest: strings.Repeat("aa", 32)}},
	}
	if s := formatDelvAnchors("ex.test.", anchors["ex.test"]); !strings.Contains(s, "static-ds 1234 13 2") {
		t.Fatalf("formatDelvAnchors: %s", s)
	}
	if cfg := formatUnboundConfig(5353, "127.0.0.1:2053", anchors); !strings.Contains(cfg, "stub-addr: 127.0.0.1@2053") || !strings.Contains(cfg, `local-zone: "ex.test." nodefault`) {
		t.Fatalf("formatUnboundConfig: %s", cfg)
	}

	// Mocked validateDNSSECCases, runBindCheckzone, runBindDNSSECVerify
	origExec := toolExec
	origUB := unboundRunner
	t.Cleanup(func() {
		toolExec = origExec
		unboundRunner = origUB
	})

	ubAddr := startMockUDPServer(t, func(q dns.Message) ([]byte, error) {
		switch strings.ToLower(q.Question.Name.String()) {
		case "nx.ex.test.":
			return buildMockReply(q, dns.RCodeNXDomain, true, nil, nil, nil)
		case "nd.ex.test.":
			return buildMockReply(q, dns.RCodeNoError, true, nil, nil, nil)
		default:
			return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, q.Question.Name.String(), dns.TypeA, 300, "192.0.2.10")}, nil, nil)
		}
	})
	unboundRunner = func(ctx context.Context, dir, dnsAddr string, anchors map[string][]dsEntry) (string, func(), error) {
		return ubAddr, func() {}, nil
	}
	toolExec = func(ctx context.Context, name string, args ...string) (string, error) {
		switch name {
		case "named-checkzone":
			return dump, nil
		case "dnssec-verify":
			return "Zone fully signed", nil
		case "delv":
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "nx.ex.test."):
				return "; fully validated\n;-$NXDOMAIN\n", nil
			case strings.Contains(joined, "nd.ex.test."):
				return "; fully validated\n;-$NXRRSET\n", nil
			default:
				return "; fully validated\nok.ex.test. 300 IN A 192.0.2.10\n", nil
			}
		default:
			return "", fmt.Errorf("unexpected exec %s", name)
		}
	}

	if got, err := runBindCheckzone(context.Background(), "bind-parity.example", "; z"); err != nil || len(got) != 2 {
		t.Fatalf("runBindCheckzone: err=%v len=%d", err, len(got))
	}
	soa := mustRR(t, "ex.test.", dns.TypeSOA, 300, "ns1.ex.test. hostmaster.ex.test. 1 3600 600 86400 300")
	if err := runBindDNSSECVerify(context.Background(), "ex.test", []dns.Record{soa, soa}); err != nil {
		t.Fatalf("runBindDNSSECVerify: %v", err)
	}

	var out bytes.Buffer
	cases := []dnssecCheckCase{
		{Label: "pos", Zone: "ex.test", QName: "ok.ex.test.", QType: dns.TypeA, WantValue: "192.0.2.10"},
		{Label: "nd", Zone: "ex.test", QName: "nd.ex.test.", QType: dns.TypeTXT, WantNoData: true},
		{Label: "nx", Zone: "ex.test", QName: "nx.ex.test.", QType: dns.TypeA, WantNXDomain: true},
	}
	if err := validateDNSSECCases(context.Background(), "unit", []string{"127.0.0.1:2053"}, anchors, cases, &out); err != nil {
		t.Fatalf("validateDNSSECCases: %v", err)
	}
	if !strings.Contains(out.String(), "3 unbound AD=1 + 3 delv +vtrace") {
		t.Fatalf("unexpected validate output: %q", out.String())
	}
}

func TestBenchV6AndWaterTortureMocked(t *testing.T) {
	pkiDir := t.TempDir()
	if err := generateTestPKI(pkiDir, []string{"127.0.0.1", "localhost"}); err != nil {
		t.Fatal(err)
	}

	var (
		dnsCount atomic.Uint64
		lruHits  atomic.Uint64
		limCount atomic.Uint64
		dynSigs  atomic.Uint64
		ede0     = uint16(0)
	)
	dynSigs.Store(1)

	// Mock UDP DNS server serving IPv6 /64 benchmark + water-torture zone
	dnsAddr := startMockUDPServer(t, func(q dns.Message) ([]byte, error) {
		dnsCount.Add(1)
		qn := strings.ToLower(q.Question.Name.String())
		switch {
		case qn == "static.torture.example.":
			ans := []dns.Record{
				mustRR(t, qn, dns.TypeA, 300, "198.51.100.1"),
				fakeRRSIGRecord(qn, dns.TypeA, 13, 1001),
			}
			return buildMockReply(q, dns.RCodeNoError, false, ans, nil, nil)
		case qn == "dyn-1.torture.example.":
			lruHits.Add(1)
			ans := []dns.Record{
				mustRR(t, qn, dns.TypeA, 300, "192.0.2.1"),
				fakeRRSIGRecord(qn, dns.TypeA, 13, 1001),
			}
			return buildMockReply(q, dns.RCodeNoError, false, ans, nil, nil)
		case strings.HasPrefix(qn, "wt-"):
			if limCount.Add(1) <= 3 {
				dynSigs.Add(1)
				return buildMockReply(q, dns.RCodeNXDomain, false, nil, nil, nil)
			}
			return buildMockReply(q, dns.RCodeServFail, false, nil, nil, &ede0)
		case q.Question.Type == dns.TypePTR:
			if q.HasEDNS {
				lruHits.Add(1)
			}
			// Reconstruct exact 32-hex IPv6 address from reversed nibble labels before .ip6.arpa.
			nibs := strings.Split(strings.TrimSuffix(qn, ".ip6.arpa."), ".")
			var revHex strings.Builder
			for i := len(nibs) - 1; i >= 0; i-- {
				revHex.WriteString(nibs[i])
			}
			tgt := fmt.Sprintf("v6-%s.%s.", revHex.String(), v6FwdZone)
			ans := []dns.Record{mustRR(t, qn, dns.TypePTR, 300, tgt)}
			if q.HasEDNS {
				ans = append(ans, fakeRRSIGRecord(qn, dns.TypePTR, 13, 2002))
			}
			return buildMockReply(q, dns.RCodeNoError, false, ans, nil, nil)
		default:
			if q.HasEDNS {
				lruHits.Add(1)
			}
			hexStr := strings.TrimPrefix(strings.Split(qn, ".")[0], "v6-")
			ipBytes, _ := hex.DecodeString(hexStr)
			var arr [16]byte
			copy(arr[:], ipBytes)
			ip := netip.AddrFrom16(arr)
			ans := []dns.Record{mustRR(t, qn, dns.TypeAAAA, 300, ip.String())}
			if q.HasEDNS {
				ans = append(ans, fakeRRSIGRecord(qn, dns.TypeAAAA, 13, 2002))
			}
			return buildMockReply(q, dns.RCodeNoError, false, ans, nil, nil)
		}
	})

	metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cnt := dnsCount.Load()
		_, _ = fmt.Fprintf(w,
			"udns_dns_answer_seconds_bucket{transport=\"udp\",le=\"0.0005\"} %d\n"+
				"udns_dns_answer_seconds_bucket{transport=\"udp\",le=\"0.005\"} %d\n"+
				"udns_dns_answer_seconds_bucket{transport=\"udp\",le=\"+Inf\"} %d\n"+
				"udns_dns_answer_seconds_count{transport=\"udp\"} %d\n"+
				"udns_dnssec_dynamic_cache_hits_total %d\n"+
				"udns_dnssec_dynamic_limited_total %d\n"+
				"udns_dnssec_dynamic_signatures_total %d\n",
			cnt, cnt, cnt, cnt, lruHits.Load(), limCount.Load(), dynSigs.Load(),
		)
	}))
	t.Cleanup(metricsSrv.Close)

	// Test bench-v6 unsigned & signed via CLI
	var out bytes.Buffer
	if err := runMain(context.Background(), []string{
		"bench-v6", "-dns", dnsAddr, "-metrics", metricsSrv.URL,
		"-count", "8", "-workers", "2", "-target-qps", "400", "-min-qps", "50",
		"-warmup", "50ms", "-duration", "150ms",
	}, &out); err != nil {
		t.Fatalf("bench-v6 unsigned: %v", err)
	}
	if err := runMain(context.Background(), []string{
		"bench-v6", "-signed", "-dns", dnsAddr, "-metrics", metricsSrv.URL,
		"-count", "8", "-workers", "2", "-target-qps", "400", "-min-qps", "50",
		"-warmup", "50ms", "-duration", "150ms",
	}, &out); err != nil {
		t.Fatalf("bench-v6 signed: %v", err)
	}

	// Test water-torture via CLI against mock REST API
	dkText, _ := makeTestDNSKEYAndDS(t, "torture.example", 13)
	apiSrv := newTestTLSServer(t, pkiDir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "sess12345678", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			_, _ = io.WriteString(w, `{"must_change_password":true}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password":
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"secret":%q}`, strings.Repeat("w", 20))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/"):
			w.Header().Set("ETag", `"rv1"`)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/generate"):
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), "1-2000") {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = io.WriteString(w, `{"code":"invalid_request"}`)
				return
			}
			_, _ = io.WriteString(w, `{"rule":{"id":"r1"}}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
			w.Header().Set("ETag", `"dv1"`)
			_, _ = io.WriteString(w, `{"state":"off","version":"dv1"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/enable"):
			_, _ = fmt.Fprintf(w, `{"state":"awaiting_ds","keys":[{"dnskey":%q}],"ds":[]}`, dkText)
		case r.Method == http.MethodGet && (r.URL.Path == "/api/v1/audit" || r.URL.Path == "/api/v1/access-log"):
			_, _ = io.WriteString(w, `{"items":[],"next_cursor":null}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	logDir := t.TempDir()
	out.Reset()
	if err := runMain(context.Background(), []string{
		"run-water-torture",
		"-url", apiSrv.URL,
		"-dns", dnsAddr,
		"-metrics", metricsSrv.URL,
		"-ca", filepath.Join(pkiDir, "ca.crt"),
		"-boot-pass", "boot-pass-1234",
		"-perm-pass", "perm-pass-1234",
		"-log-dir", logDir,
		"-flood", "150",
		"-probes", "10",
	}, &out); err != nil {
		t.Fatalf("run-water-torture: %v", err)
	}
	if !strings.Contains(out.String(), "5/6 water-torture") {
		t.Fatalf("unexpected wt output: %q", out.String())
	}
}

func TestScenariosAndRollingMocked(t *testing.T) {
	pkiDir := t.TempDir()
	if err := generateTestPKI(pkiDir, []string{"127.0.0.1", "localhost"}); err != nil {
		t.Fatal(err)
	}

	origExec := toolExec
	origUB := unboundRunner
	t.Cleanup(func() {
		toolExec = origExec
		unboundRunner = origUB
	})

	// Shared mock cluster state
	var (
		mu             sync.Mutex
		overrideActive bool
		syncPTRActive  bool
		cskRolled      bool
		algRolled      bool
		rollUpgraded   bool
		rollRuleAdded  bool
		v17Written     bool
		afterV4Written bool
	)

	dkV4Fwd1, dsV4Fwd1 := makeTestDNSKEYAndDS(t, ipv4FwdZone, 13)
	dkV4Fwd2, dsV4Fwd2 := makeTestDNSKEYAndDS(t, ipv4FwdZone, 13)
	dkV4Rev, _ := makeTestDNSKEYAndDS(t, ipv4RevZone, 13)
	dkV6Rev, _ := makeTestDNSKEYAndDS(t, v6RevZone, 13)
	dkV6Fwd, _ := makeTestDNSKEYAndDS(t, v6FwdZone, 13)
	dkAuto, _ := makeTestDNSKEYAndDS(t, autoPTRZone, 13)
	dkEd, _ := makeTestDNSKEYAndDS(t, ed25519Zone, 15)
	dkAlg13, dsAlg13 := makeTestDNSKEYAndDS(t, algRollZone, 13)
	dkAlg15, _ := makeTestDNSKEYAndDS(t, algRollZone, 15)
	dkXFR, _ := makeTestDNSKEYAndDS(t, xfrSignedZ, 13)

	sampleV6IP := netip.MustParseAddr("2001:db8:abcd:1:dead:beef:cafe:1234")
	sampleV6PTR := ipv6ReverseFQDN(sampleV6IP)
	sampleV6Fwd := fmt.Sprintf("v6-%s.%s.", ipv6Hex32(sampleV6IP), v6FwdZone)

	bindDump := strings.Join([]string{
		"ns1." + bindParityZone + ". 3600 IN A 192.0.2.1",
		"dec-0015." + bindParityZone + ". 300 IN A 192.0.2.20",
	}, "\n")

	makeDNSHandler := func(isOldNode bool) func(dns.Message) ([]byte, error) {
		return func(q dns.Message) ([]byte, error) {
			mu.Lock()
			ov := overrideActive
			sp := syncPTRActive
			csk := cskRolled
			alg := algRolled
			upg := rollUpgraded
			rrAdd := rollRuleAdded
			v17 := v17Written
			aft4 := afterV4Written
			mu.Unlock()

			qn := strings.ToLower(q.Question.Name.String())
			qt := q.Question.Type

			sigsFor := func(owner string, cov dns.Type, zAlg uint8, tag uint16) []dns.Record {
				if !q.HasEDNS {
					return nil
				}
				return []dns.Record{fakeRRSIGRecord(owner, cov, zAlg, tag)}
			}

			switch {
			// Scenario 1: BIND parity
			case qn == "ns1."+bindParityZone+".":
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 3600, "192.0.2.1")}, nil, nil)
			case qn == "dec-0015."+bindParityZone+".":
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 300, "192.0.2.20")}, nil, nil)

			// Scenario 2 & 4: IPv4 linked_pair
			case qn == "10."+ipv4RevZone+"." && qt == dns.TypePTR:
				return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypePTR, 3600, "host-10."+ipv4FwdZone+".")}, sigsFor(qn, dns.TypePTR, 13, 1)...), nil, nil)
			case qn == "10."+ipv4RevZone+"." && qt == dns.TypeTXT:
				return buildMockReply(q, dns.RCodeNoError, true, nil, sigsFor(qn, dns.TypeNSEC, 13, 1), nil)
			case qn == "42."+ipv4RevZone+"." && qt == dns.TypePTR:
				val := "host-42." + ipv4FwdZone + "."
				if ov {
					val = "srv-especial.example.com."
				}
				return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypePTR, 300, val)}, sigsFor(qn, dns.TypePTR, 13, 1)...), nil, nil)
			case qn == "50."+ipv4RevZone+"." && qt == dns.TypePTR:
				val := "host-50." + ipv4FwdZone + "."
				if sp {
					val = "mail." + ipv4FwdZone + "."
				}
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypePTR, 300, val)}, nil, nil)
			case qn == "15."+ipv4RevZone+"." && qt == dns.TypeTXT:
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeTXT, 300, `"extra-meta"`)}, nil, nil)
			case qn == "15."+ipv4RevZone+"." && qt == dns.TypePTR:
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypePTR, 3600, "host-15."+ipv4FwdZone+".")}, nil, nil)
			case qn == "255."+ipv4RevZone+".":
				return buildMockReply(q, dns.RCodeNXDomain, true, nil, sigsFor(qn, dns.TypeNSEC, 13, 1), nil)
			case qn == "host-10."+ipv4FwdZone+"." && qt == dns.TypeA:
				ans := []dns.Record{mustRR(t, qn, dns.TypeA, 3600, "192.0.2.10")}
				if q.HasEDNS {
					ans = append(ans, fakeRRSIGRecord(qn, dns.TypeA, 13, dsV4Fwd1.Tag))
					if csk {
						ans = append(ans, fakeRRSIGRecord(qn, dns.TypeA, 13, dsV4Fwd2.Tag))
					}
				}
				return buildMockReply(q, dns.RCodeNoError, true, ans, nil, nil)
			case qn == "host-10."+ipv4FwdZone+"." && qt == dns.TypeAAAA:
				return buildMockReply(q, dns.RCodeNoError, true, nil, sigsFor(qn, dns.TypeNSEC, 13, dsV4Fwd1.Tag), nil)
			case qn == "host-70."+ipv4FwdZone+"." && qt == dns.TypeA:
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 3600, "192.0.2.70")}, nil, nil)
			case qn == "host-70."+ipv4FwdZone+"." && qt == dns.TypeTXT:
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeTXT, 300, `"rrtype-coexist"`)}, nil, nil)
			case qn == "host-43."+ipv4FwdZone+".":
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 3600, "192.0.2.43")}, nil, nil)
			case qn == "host-42."+ipv4FwdZone+".":
				if ov && !q.HasEDNS {
					return buildMockReply(q, dns.RCodeNXDomain, true, nil, nil, nil)
				}
				if ov && q.HasEDNS {
					return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypeA, 300, "198.51.100.99")}, sigsFor(qn, dns.TypeA, 13, dsV4Fwd1.Tag)...), nil, nil)
				}
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 3600, "192.0.2.42")}, nil, nil)
			case qn == "mail."+ipv4FwdZone+".":
				return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypeA, 300, "192.0.2.50")}, sigsFor(qn, dns.TypeA, 13, dsV4Fwd1.Tag)...), nil, nil)
			case qn == "wildmatch."+ipv4FwdZone+"." && qt == dns.TypeA:
				return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypeA, 300, "198.51.100.99")}, sigsFor(qn, dns.TypeA, 13, dsV4Fwd1.Tag)...), nil, nil)
			case qn == "wildmatch."+ipv4FwdZone+"." && qt == dns.TypeTXT:
				return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypeTXT, 300, `"from-wildcard"`)}, sigsFor(qn, dns.TypeTXT, 13, dsV4Fwd1.Tag)...), nil, nil)
			case qn == "wildmatch."+ipv4FwdZone+"." && qt == dns.TypeMX:
				return buildMockReply(q, dns.RCodeNoError, true, nil, sigsFor(qn, dns.TypeNSEC, 13, dsV4Fwd1.Tag), nil)
			case qn == "leaf.ent-3."+ipv4FwdZone+".":
				return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypeA, 300, "192.0.2.3")}, sigsFor(qn, dns.TypeA, 13, dsV4Fwd1.Tag)...), nil, nil)
			case qn == "ent-3."+ipv4FwdZone+".":
				return buildMockReply(q, dns.RCodeNoError, true, nil, sigsFor(qn, dns.TypeNSEC, 13, dsV4Fwd1.Tag), nil)
			case qn == "sub.host-10."+ipv4FwdZone+".":
				return buildMockReply(q, dns.RCodeNXDomain, true, nil, sigsFor(qn, dns.TypeNSEC, 13, dsV4Fwd1.Tag), nil)

			// Scenario 3 & 4: IPv6 /64
			case strings.HasSuffix(qn, "."+v6RevZone+"."):
				if qn == "d.a.e.d."+v6RevZone+"." || qt == dns.TypeTXT {
					return buildMockReply(q, dns.RCodeNoError, true, nil, sigsFor(qn, dns.TypeNSEC, 13, 2), nil)
				}
				if qn == "z."+v6RevZone+"." {
					return buildMockReply(q, dns.RCodeNXDomain, true, nil, sigsFor(qn, dns.TypeNSEC, 13, 2), nil)
				}
				// Reconstruct matching target for any /64 test address
				for _, s := range []string{"2001:db8:abcd:1::1", "2001:db8:abcd:1:dead:beef:cafe:1234", "2001:db8:abcd:1:ffff:ffff:ffff:fffe"} {
					ip := netip.MustParseAddr(s)
					if qn == ipv6ReverseFQDN(ip) {
						tgt := fmt.Sprintf("v6-%s.%s.", ipv6Hex32(ip), v6FwdZone)
						return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypePTR, 3600, tgt)}, sigsFor(qn, dns.TypePTR, 13, 2)...), nil, nil)
					}
				}
				return buildMockReply(q, dns.RCodeNXDomain, true, nil, nil, nil)
			case strings.HasSuffix(qn, "."+v6FwdZone+"."):
				if qt == dns.TypeTXT {
					return buildMockReply(q, dns.RCodeNoError, true, nil, sigsFor(qn, dns.TypeNSEC, 13, 3), nil)
				}
				if qn == "missing-v6."+v6FwdZone+"." {
					return buildMockReply(q, dns.RCodeNXDomain, true, nil, sigsFor(qn, dns.TypeNSEC, 13, 3), nil)
				}
				for _, s := range []string{"2001:db8:abcd:1::1", "2001:db8:abcd:1:dead:beef:cafe:1234", "2001:db8:abcd:1:ffff:ffff:ffff:fffe"} {
					ip := netip.MustParseAddr(s)
					if qn == fmt.Sprintf("v6-%s.%s.", ipv6Hex32(ip), v6FwdZone) {
						return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypeAAAA, 3600, ip.String())}, sigsFor(qn, dns.TypeAAAA, 13, 3)...), nil, nil)
					}
				}
				return buildMockReply(q, dns.RCodeNXDomain, true, nil, nil, nil)

			// Auto-PTR + Ed25519 + Alg Rollover
			case qn == "77."+autoPTRZone+"." && qt == dns.TypePTR:
				return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypePTR, 300, "dyn-198-51-100-77.isp.example.net.")}, sigsFor(qn, dns.TypePTR, 13, 4)...), nil, nil)
			case qn == "5."+autoPTRZone+"." && qt == dns.TypePTR:
				return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypePTR, 300, "static-gw.isp.example.net.")}, sigsFor(qn, dns.TypePTR, 13, 4)...), nil, nil)
			case qn == "77."+autoPTRZone+"." && qt == dns.TypeTXT:
				return buildMockReply(q, dns.RCodeNoError, true, nil, sigsFor(qn, dns.TypeNSEC, 13, 4), nil)
			case qn == "sub.77."+autoPTRZone+".":
				return buildMockReply(q, dns.RCodeNXDomain, true, nil, sigsFor(qn, dns.TypeNSEC, 13, 4), nil)
			case qn == "ed-7."+ed25519Zone+"." && qt == dns.TypeA:
				return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypeA, 300, "203.0.113.7")}, sigsFor(qn, dns.TypeA, 15, 5)...), nil, nil)
			case qn == "ed-7."+ed25519Zone+"." && qt == dns.TypeTXT:
				return buildMockReply(q, dns.RCodeNoError, true, nil, sigsFor(qn, dns.TypeNSEC, 15, 5), nil)
			case qn == "ed-999."+ed25519Zone+".":
				return buildMockReply(q, dns.RCodeNXDomain, true, nil, sigsFor(qn, dns.TypeNSEC, 15, 5), nil)
			case qn == algRollZone+"." && qt == dns.TypeDNSKEY:
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{fakeDNSKEYRecord(qn, 13)}, nil, nil)
			case qn == "alg-7."+algRollZone+"." && qt == dns.TypeA:
				ans := []dns.Record{mustRR(t, qn, dns.TypeA, 300, "192.0.2.7")}
				if q.HasEDNS {
					ans = append(ans, fakeRRSIGRecord(qn, dns.TypeA, 13, dsAlg13.Tag))
					if alg {
						ans = append(ans, fakeRRSIGRecord(qn, dns.TypeA, 15, 1515))
					}
				}
				return buildMockReply(q, dns.RCodeNoError, true, ans, nil, nil)
			case qn == "alg-7."+algRollZone+"." && qt == dns.TypeTXT:
				auth := []dns.Record{fakeRRSIGRecord(qn, dns.TypeNSEC, 13, dsAlg13.Tag)}
				if alg {
					auth = append(auth, fakeRRSIGRecord(qn, dns.TypeNSEC, 15, 1515))
				}
				return buildMockReply(q, dns.RCodeNoError, true, nil, auth, nil)
			case qn == "alg-999."+algRollZone+".":
				auth := []dns.Record{fakeRRSIGRecord(qn, dns.TypeNSEC, 13, dsAlg13.Tag)}
				if alg {
					auth = append(auth, fakeRRSIGRecord(qn, dns.TypeNSEC, 15, 1515))
				}
				return buildMockReply(q, dns.RCodeNXDomain, true, nil, auth, nil)

			// Scenario 6a: Import/Export & XFR
			case qn == "dyn-4999."+impDynZone+".":
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeTXT, 300, `"item-4999"`)}, nil, nil)
			case qn == "exp-17."+impExpZone+".":
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 300, "192.0.2.17")}, nil, nil)
			case qn == "x-1."+xfrSignedZ+".":
				return buildMockReply(q, dns.RCodeNoError, true, append([]dns.Record{mustRR(t, qn, dns.TypeA, 300, "192.0.2.1")}, sigsFor(qn, dns.TypeA, 13, 7777)...), nil, nil)
			case qn == "x-1."+xfrUnsignedZ+".":
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 300, "192.0.2.1")}, nil, nil)

			// Scenario 6b/6c: Rolling v3 <-> v4
			case qn == "base."+rollFwdZone+".":
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 300, "203.0.113.1")}, nil, nil)
			case qn == "after-v4."+rollFwdZone+"." && aft4:
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 300, "203.0.113.99")}, nil, nil)
			case qn == "from-v17."+rollFwdZone+"." && v17:
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 300, "203.0.113.17")}, nil, nil)
			case qn == "rhost-25."+rollFwdZone+"." && (!isOldNode || upg):
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 3600, "203.0.113.25")}, nil, nil)
			case qn == "25."+rollRevZone+"." && (!isOldNode || upg):
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypePTR, 3600, "rhost-25."+rollFwdZone+".")}, nil, nil)
			case qn == "upg-5."+rollFwdZone+"." && rrAdd:
				return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeTXT, 300, `"from-upgraded-v4"`)}, nil, nil)
			}
			return buildMockReply(q, dns.RCodeNXDomain, true, nil, nil, nil)
		}
	}

	axfrHandler := func(zone string) [][]byte {
		soa := mustRR(t, zone, dns.TypeSOA, 300, "ns1."+zone+" hostmaster."+zone+" 1 3600 600 86400 300")
		ns := mustRR(t, zone, dns.TypeNS, 300, "ns1."+zone)
		recs := []dns.Record{soa, ns}
		isSigned := zone == xfrSignedZ+"."
		if isSigned {
			recs = append(recs, fakeDNSKEYRecord(zone, 13))
			recs = append(recs, fakeRRSIGRecord(zone, dns.TypeSOA, 13, 7777))
			recs = append(recs, fakeRRSIGRecord(zone, dns.TypeDNSKEY, 13, 7777))
			recs = append(recs, mustRR(t, zone, dns.TypeNSEC, 300, "x-1."+zone+" NS SOA RRSIG NSEC DNSKEY"))
		}
		for i := 1; i <= 20; i++ {
			ip := fmt.Sprintf("192.0.2.%d", i)
			if i == 5 {
				ip = "203.0.113.55"
			}
			own := fmt.Sprintf("x-%d.%s", i, zone)
			recs = append(recs, mustRR(t, own, dns.TypeA, 300, ip))
			if isSigned {
				recs = append(recs, fakeRRSIGRecord(own, dns.TypeA, 13, 7777))
				recs = append(recs, mustRR(t, own, dns.TypeNSEC, 300, zone+" A RRSIG NSEC"))
			}
		}
		recs = append(recs, soa)
		q := dns.Message{Header: dns.Header{ID: 1}, Question: dns.Question{Name: soa.Name, Type: dns.TypeAXFR, Class: dns.ClassIN}}
		f, _ := buildMockReply(q, dns.RCodeNoError, false, recs, nil, nil)
		return [][]byte{f}
	}

	dns1Addr := startMockDualDNSServer(t, makeDNSHandler(false), axfrHandler)
	dns2Addr := startMockDualDNSServer(t, makeDNSHandler(true), axfrHandler)

	unboundRunner = func(ctx context.Context, dir, dnsAddr string, anchors map[string][]dsEntry) (string, func(), error) {
		return dnsAddr, func() {}, nil
	}
	toolExec = func(ctx context.Context, name string, args ...string) (string, error) {
		switch name {
		case "named-checkzone":
			return bindDump, nil
		case "dnssec-verify":
			return "OK", nil
		case "delv":
			// Extract -q <qname> and -t <qtype>
			var qn, qt string
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "-q" {
					qn = strings.ToLower(args[i+1])
				}
				if args[i] == "-t" {
					qt = strings.ToUpper(args[i+1])
				}
			}
			switch {
			case strings.Contains(qn, "255.") || strings.Contains(qn, "sub.") || strings.HasPrefix(qn, "z.") || strings.HasPrefix(qn, "missing-v6.") || strings.Contains(qn, "999."):
				return "; fully validated\n;-$NXDOMAIN\n", nil
			case qt == "TXT" && !strings.HasPrefix(qn, "wildmatch."):
				return "; fully validated\n;-$NXRRSET\n", nil
			case qt == "AAAA" && strings.HasPrefix(qn, "host-10."):
				return "; fully validated\n;-$NXRRSET\n", nil
			case qt == "MX" || strings.HasPrefix(qn, "ent-3.") || strings.HasPrefix(qn, "d.a.e.d."):
				return "; fully validated\n;-$NXRRSET\n", nil
			case qn == sampleV6PTR:
				return "; fully validated\n" + sampleV6PTR + " 3600 IN PTR " + sampleV6Fwd + "\n", nil
			case qn == sampleV6Fwd:
				return "; fully validated\n" + sampleV6Fwd + " 3600 IN AAAA " + sampleV6IP.String() + "\n", nil
			default:
				return "; fully validated\n" + qn + " 300 IN " + qt + " host-10.clients.example.com. srv-especial.example.com. 192.0.2.10 192.0.2.50 198.51.100.99 \"from-wildcard\" 192.0.2.3 dyn-198-51-100-77.isp.example.net. static-gw.isp.example.net. 203.0.113.7 192.0.2.7\n", nil
			}
		default:
			return "", errors.New("unexpected toolExec: " + name)
		}
	}

	makeAPIServer := func(isNew bool) *httptest.Server {
		return newTestTLSServer(t, pkiDir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
				http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "sess-abcdef01", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				_, _ = io.WriteString(w, `{"must_change_password":false}`)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprintf(w, `{"secret":%q}`, strings.Repeat("k", 20))
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/status":
				warns := `[]`
				if isNew && rollRuleAdded && !rollUpgraded {
					warns = `[{"code":"incompatible_version","detail":"peer v3"}]`
				}
				_, _ = fmt.Fprintf(w, `{"state":"synchronized","peers_total":1,"peers_connected":1,"pending_batches":0,"warnings":%s}`, warns)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{}`)
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/zones/") && strings.Count(r.URL.Path, "/") == 4:
				w.Header().Set("ETag", `"zv1"`)
				_, _ = io.WriteString(w, `{"version":"zv1"}`)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/keys/import"):
				if strings.Contains(r.URL.Path, ipv4FwdZone) {
					_, _ = fmt.Fprintf(w, `{"state":"active","keys":[{"key_tag":%d,"algorithm":13,"dnskey":%q}],"ds":[{"key_tag":%d,"algorithm":13,"digest_type":2,"digest":%q}]}`,
						dsV4Fwd1.Tag, dkV4Fwd1, dsV4Fwd1.Tag, dsV4Fwd1.Digest)
				} else {
					_, _ = fmt.Fprintf(w, `{"state":"active","keys":[{"key_tag":%d,"algorithm":13,"dnskey":%q}],"ds":[{"key_tag":%d,"algorithm":13,"digest_type":2,"digest":%q}]}`,
						dsAlg13.Tag, dkAlg13, dsAlg13.Tag, dsAlg13.Digest)
				}
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/import"):
				raw, _ := io.ReadAll(r.Body)
				if strings.Contains(string(raw), `"generate_mode":"expand"`) && strings.Contains(string(raw), "1-5000") {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = io.WriteString(w, `{"code":"invalid_request"}`)
					return
				}
				if strings.Contains(r.URL.Path, bindParityZone) {
					_, _ = io.WriteString(w, `{"imported":3,"generate_rules":10}`)
				} else {
					_, _ = io.WriteString(w, `{"imported":1,"generate_rules":1}`)
				}
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/export"):
				_, _ = io.WriteString(w, "$ORIGIN "+impDynZone+".\nstatic 300 IN A 192.0.2.1\n$GENERATE 1-5000 dyn-$ 300 IN TXT \"item-$\"\n")
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrsets"):
				switch {
				case strings.Contains(r.URL.Path, bindParityZone) || strings.Contains(r.URL.Path, impDynZone):
					_, _ = io.WriteString(w, `{"items":[{"name":"@","type":"SOA"},{"name":"@","type":"NS"},{"name":"ns1","type":"A"}]}`)
				case strings.Contains(r.URL.Path, impExpZone):
					items := make([]string, 0, 22)
					for range 22 {
						items = append(items, `{"name":"x","type":"A"}`)
					}
					_, _ = fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(items, ","))
				default:
					_, _ = io.WriteString(w, `{"items":[{"name":"@","type":"SOA"},{"name":"@","type":"NS"}]}`)
				}
			case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/"):
				switch {
				case strings.Contains(r.URL.Path, "/"+ipv4RevZone+"/rrsets/42/PTR"):
					overrideActive = true
				case strings.Contains(r.URL.Path, "/"+ipv4FwdZone+"/rrsets/mail/A"):
					syncPTRActive = true
				case strings.Contains(r.URL.Path, "/"+rollFwdZone+"/rrsets/after-v4/A"):
					afterV4Written = true
				case strings.Contains(r.URL.Path, "/"+rollFwdZone+"/rrsets/from-v17/A"):
					v17Written = true
				}
				w.Header().Set("ETag", `"rv42"`)
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{}`)
			case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/rrsets/"):
				if strings.Contains(r.URL.Path, "/"+ipv4RevZone+"/rrsets/42/PTR") {
					overrideActive = false
				}
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/generate/preview"):
				_, _ = io.WriteString(w, `{"paired_override_suppressed":true,"source":"nxdomain"}`)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/generate"):
				if strings.Contains(r.URL.Path, rollRevZone) || strings.Contains(r.URL.Path, rollFwdZone) {
					rollRuleAdded = true
				}
				_, _ = io.WriteString(w, `{"rule":{"id":"r-gen-1"}}`)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/generate"):
				if strings.Contains(r.URL.Path, ipv4FwdZone) {
					_, _ = fmt.Fprintf(w, `{"items":[{"id":"paired-1","inherited_pair":true,"source_zone":%q}]}`, ipv4RevZone)
				} else {
					_, _ = fmt.Fprintf(w, `{"items":[{"id":"r-gen-1","inherited_pair":false,"linked_zone":%q}]}`, ipv4FwdZone)
				}
			case r.Method == http.MethodPut && (strings.HasSuffix(r.URL.Path, "/options") || strings.HasSuffix(r.URL.Path, "/transfer")):
				_, _ = io.WriteString(w, `{}`)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
				w.Header().Set("ETag", `"dv1"`)
				_, _ = io.WriteString(w, `{"state":"active","version":"dv1"}`)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/enable"):
				var dk string
				switch {
				case strings.Contains(r.URL.Path, ipv4RevZone):
					dk = dkV4Rev
				case strings.Contains(r.URL.Path, v6RevZone):
					dk = dkV6Rev
				case strings.Contains(r.URL.Path, v6FwdZone):
					dk = dkV6Fwd
				case strings.Contains(r.URL.Path, autoPTRZone):
					dk = dkAuto
				case strings.Contains(r.URL.Path, ed25519Zone):
					dk = dkEd
				default:
					dk = dkXFR
				}
				_, _ = fmt.Fprintf(w, `{"state":"awaiting_ds","keys":[{"dnskey":%q}],"ds":[]}`, dk)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/roll-key"):
				if strings.Contains(r.URL.Path, ipv4FwdZone) {
					cskRolled = true
					_, _ = fmt.Fprintf(w, `{"state":"rolling","keys":[{"key_tag":%d,"algorithm":13,"dnskey":%q},{"key_tag":%d,"algorithm":13,"dnskey":%q}],"ds":[]}`,
						dsV4Fwd1.Tag, dkV4Fwd1, dsV4Fwd2.Tag, dkV4Fwd2)
				} else {
					algRolled = true
					_, _ = fmt.Fprintf(w, `{"state":"rolling","keys":[{"key_tag":%d,"algorithm":13,"dnskey":%q},{"key_tag":1515,"algorithm":15,"dnskey":%q}],"ds":[]}`,
						dsAlg13.Tag, dkAlg13, dkAlg15)
				}
			case r.Method == http.MethodGet && (r.URL.Path == "/api/v1/audit" || r.URL.Path == "/api/v1/access-log"):
				_, _ = io.WriteString(w, `{"items":[],"next_cursor":null}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
	}

	api1 := makeAPIServer(true)
	api2 := makeAPIServer(false)
	metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "udns_sync_invalid_batches_total 0\n")
	}))
	t.Cleanup(metricsSrv.Close)

	statePath := filepath.Join(t.TempDir(), "state.json")
	rollState := filepath.Join(t.TempDir(), "roll.json")
	logDir := t.TempDir()
	caPath := filepath.Join(pkiDir, "ca.crt")

	var out bytes.Buffer
	if err := runMain(context.Background(), []string{
		"run-main",
		"-ns1-url", api1.URL, "-ns2-url", api2.URL,
		"-ns1-dns", dns1Addr, "-ns2-dns", dns2Addr,
		"-ca", caPath, "-boot-pass", "boot-pass-1234", "-perm-pass", "perm-pass-1234",
		"-state-out", statePath,
	}, &out); err != nil {
		t.Fatalf("run-main: %v", err)
	}
	if err := runMain(context.Background(), []string{
		"sign-v6",
		"-ns1-url", api1.URL, "-ns2-url", api2.URL,
		"-ns1-dns", dns1Addr, "-ns2-dns", dns2Addr,
		"-ca", caPath, "-state", statePath,
	}, &out); err != nil {
		t.Fatalf("sign-v6: %v", err)
	}
	if err := runMain(context.Background(), []string{
		"run-dnssec-xfr",
		"-ns1-url", api1.URL, "-ns2-url", api2.URL,
		"-ns1-dns", dns1Addr, "-ns2-dns", dns2Addr,
		"-ca", caPath, "-state", statePath, "-log-dir", logDir, "-subnet", "172.20.0.0/16",
	}, &out); err != nil {
		t.Fatalf("run-dnssec-xfr: %v", err)
	}
	if err := runMain(context.Background(), []string{
		"rolling-before",
		"-new-url", api1.URL, "-old-url", api2.URL,
		"-new-dns", dns1Addr, "-old-dns", dns2Addr,
		"-new-metrics", metricsSrv.URL, "-old-metrics", metricsSrv.URL,
		"-ca", caPath, "-boot-pass", "boot-pass-1234", "-perm-pass", "perm-pass-1234",
		"-state", rollState,
	}, &out); err != nil {
		t.Fatalf("rolling-before: %v", err)
	}
	mu.Lock()
	rollUpgraded = true
	mu.Unlock()
	if err := runMain(context.Background(), []string{
		"rolling-after",
		"-new-url", api1.URL, "-old-url", api2.URL,
		"-new-dns", dns1Addr, "-old-dns", dns2Addr,
		"-new-metrics", metricsSrv.URL, "-old-metrics", metricsSrv.URL,
		"-ca", caPath, "-state", rollState, "-log-dir", logDir,
	}, &out); err != nil {
		t.Fatalf("rolling-after: %v", err)
	}
}

func TestCLIDispatchErrors(t *testing.T) {
	var out bytes.Buffer
	cases := [][]string{
		nil,
		{"unknown-subcmd"},
		{"cert"},
		{"run-main"},
		{"sign-v6"},
		{"bench-v6"},
		{"run-dnssec-xfr"},
		{"run-water-torture"},
		{"rolling-before"},
		{"rolling-after"},
		{"scan-secrets"},
		{"scan-secrets", "-dir", t.TempDir(), "-secret-file", "invalid-no-eq"},
	}
	for _, args := range cases {
		if err := runMain(context.Background(), args, &out); err == nil {
			t.Errorf("runMain(%v) unexpectedly succeeded", args)
		}
	}
	var lf stringListFlag
	_ = lf.Set("a")
	_ = lf.Set("b")
	if lf.String() != "a,b" {
		t.Fatalf("stringListFlag=%q", lf.String())
	}
}

func TestClientAndValidateEdgeCases(t *testing.T) {
	// Test doJSON 429 retry + signInPermanent fallback to permPass + paginated audit export.
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/retry":
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = io.WriteString(w, `{"ok":true}`)
		case "/api/v1/session":
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), "boot-old") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "perm-cookie", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			_, _ = io.WriteString(w, `{"must_change_password":false}`)
		case "/api/v1/audit", "/api/v1/access-log":
			if r.URL.Query().Get("cursor") == "" {
				_, _ = io.WriteString(w, `{"items":[{"id":1}],"next_cursor":"c2"}`)
				return
			}
			_, _ = io.WriteString(w, `{"items":[{"id":2}],"next_cursor":null}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)

	rc := &restClient{base: srv.URL, http: srv.Client()}
	code, _, _, err := rc.doJSON(context.Background(), http.MethodGet, "/retry", "", "", "etag1", "", nil)
	if err != nil || code != http.StatusOK || attempts.Load() != 2 {
		t.Fatalf("429 retry failed: code=%d attempts=%d err=%v", code, attempts.Load(), err)
	}
	ck, err := rc.signInPermanent(context.Background(), "admin", "boot-old", "perm-new")
	if err != nil || ck != "perm-cookie" {
		t.Fatalf("signInPermanent fallback: ck=%q err=%v", ck, err)
	}
	logDir := t.TempDir()
	if err := exportAuditAndAccessLogs(context.Background(), rc, "tok", "n1", logDir); err != nil {
		t.Fatalf("exportAuditAndAccessLogs: %v", err)
	}
	if _, err := fetchMetricsText(context.Background(), srv.URL+"/bad"); err == nil {
		t.Fatal("expected HTTP 500 error from fetchMetricsText")
	}

	// Test queryDNS TCP fallback on TC=1 and assertUnboundValidated error paths.
	tcAddr := startMockDualDNSServer(t, func(q dns.Message) ([]byte, error) {
		// Return TC=1 on UDP unless qname is ad0.test. (AD=0) or badval.test.
		qn := strings.ToLower(q.Question.Name.String())
		switch qn {
		case "ad0.test.":
			return buildMockReply(q, dns.RCodeNoError, false, []dns.Record{mustRR(t, qn, dns.TypeA, 300, "192.0.2.1")}, nil, nil)
		case "badval.test.":
			return buildMockReply(q, dns.RCodeNoError, true, []dns.Record{mustRR(t, qn, dns.TypeA, 300, "192.0.2.99")}, nil, nil)
		default:
			buf := make([]byte, 512)
			var b dns.Builder
			b.Reset(buf, dns.Header{ID: q.Header.ID, Response: true, Authoritative: true, AuthenticData: true, Truncated: true})
			_ = b.AddQuestion(q.Question)
			_ = b.AddRecord(dns.SectionAnswer, mustRR(t, qn, dns.TypeA, 300, "192.0.2.1"))
			w, err := b.Finish()
			return append([]byte(nil), w...), err
		}
	}, nil)

	if rep, err := queryDNS(context.Background(), tcAddr, "tc.test.", dns.TypeA, false); err != nil || rep.Header.RCode != dns.RCodeNoError {
		t.Fatalf("queryDNS TC fallback: err=%v", err)
	}
	if err := assertUnboundValidated(context.Background(), tcAddr, 1, "ad0.test.", dns.TypeA, dns.RCodeNoError, "192.0.2.1", false); err == nil {
		t.Fatal("expected AD=0 error")
	}
	if err := assertUnboundValidated(context.Background(), tcAddr, 2, "badval.test.", dns.TypeA, dns.RCodeNoError, "192.0.2.1", false); err == nil {
		t.Fatal("expected value mismatch error")
	}
	if err := assertUnboundValidated(context.Background(), tcAddr, 3, "badval.test.", dns.TypeA, dns.RCodeNoError, "", true); err == nil {
		t.Fatal("expected non-empty answer error")
	}
	if err := assertUnboundValidated(context.Background(), tcAddr, 4, "badval.test.", dns.TypeA, dns.RCodeNXDomain, "", true); err == nil {
		t.Fatal("expected rcode mismatch error")
	}
	if _, err := pickFreePort(context.Background()); err != nil {
		t.Fatalf("pickFreePort: %v", err)
	}
}
