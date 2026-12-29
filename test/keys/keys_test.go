package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

// startDynamicTLSHTTPServer starts an HTTPS server whose certificate comes exclusively from certPtr.
func startDynamicTLSHTTPServer(t *testing.T, handler http.Handler, certPtr *atomic.Pointer[tls.Certificate]) (baseURL, hostPort string) {
	t.Helper()
	var lc net.ListenConfig
	rawLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certPtr.Load(), nil
		},
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = tlsLn.Close()
	})
	hp := rawLn.Addr().String()
	return "https://" + hp, hp
}

func TestKeysCertPickIPCanariesAndSecrets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"cert", "-dir", dir, "-hosts", "ns1,ns2,127.0.0.1,localhost"}, &out); err != nil {
		t.Fatalf("cert: %v", err)
	}
	for _, f := range []string{"ca.crt", "ca.key", "server.crt", "server.key", "pebble.crt", "pebble.key", "pebble-config.json"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Size() == 0 {
			t.Fatalf("missing %s: err=%v", f, err)
		}
	}

	out.Reset()
	if err := runMain(t.Context(), []string{"pick-ip", "-subnet", "172.25.0.0/16"}, &out); err != nil {
		t.Fatalf("pick-ip /16: %v", err)
	}
	if strings.TrimSpace(out.String()) != "172.25.0.50" {
		t.Fatalf("pick-ip /16 = %q, want 172.25.0.50", out.String())
	}
	if ip, err := pickFreeIP("192.0.2.0/28"); err != nil || ip != "192.0.2.10" {
		t.Fatalf("pickFreeIP /28 = %q err=%v", ip, err)
	}
	if _, err := pickFreeIP("2001:db8::/64"); err == nil {
		t.Fatal("expected error for IPv6 subnet")
	}
	if _, err := pickFreeIP("not-a-cidr"); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}

	leaf, err := generateLeafCert(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"), "ns1", []string{"ns1", "127.0.0.1"})
	if err != nil {
		t.Fatalf("generateLeafCert: %v", err)
	}
	if len(leaf.Fingerprint) != 64 || !strings.Contains(leaf.EncKeyPEM, "BEGIN ENCRYPTED PRIVATE KEY") {
		t.Fatalf("unexpected leaf: fp=%q", leaf.Fingerprint)
	}
	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "ns1"},
		DNSNames: []string{"ns1", "localhost"},
	}, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	chain, fp, err := signCSR(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"), csrPEM)
	if err != nil || len(fp) != 64 || !strings.Contains(chain, "BEGIN CERTIFICATE") {
		t.Fatalf("signCSR: err=%v fp=%q", err, fp)
	}
	if _, _, err := signCSR(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"), "bad-csr"); err == nil {
		t.Fatal("expected signCSR error on invalid CSR")
	}

	cb := newCanaryBook()
	cb.add("short", "123")
	cb.add("pass", "EphemeralTestPass-98765")
	cb.addPEM("leaf_key", leaf.PlainKeyPEM)
	cb.addBINDPrivate("bind_priv", "Private-key-format: v1.3\nAlgorithm: 13\nPrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
	snap := cb.snapshot()
	if _, ok := snap["short"]; ok {
		t.Fatal("short canary should be ignored")
	}
	if _, ok := snap["bind_priv_privatekey"]; !ok {
		t.Fatal("expected bind_priv_privatekey canary")
	}

	logDir := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "service.log"), []byte("{\"msg\":\"all clean\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mkFile := filepath.Join(t.TempDir(), "master.key")
	mkHex := strings.Repeat("ab", 32)
	if err := os.WriteFile(mkFile, []byte(mkHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(t.TempDir(), "state.json")
	if err := saveState(stateFile, persistedState{Canaries: snap}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYS_SECRET_ENV_TEST", "EnvSecretCanary-999999")
	out.Reset()
	if err := runMain(t.Context(), []string{"scan-secrets", "-state", stateFile, "-dir", logDir, "-secret-file", "mk=" + mkFile}, &out); err != nil {
		t.Fatalf("clean scan-secrets failed: %v", err)
	}

	mkForms, err := loadSecretFileForms("mk", mkFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "debug.log"), []byte("oops "+mkForms["mk_raw_b64"]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMain(t.Context(), []string{"scan-secrets", "-state", stateFile, "-dir", logDir, "-secret-file", "mk=" + mkFile}, io.Discard); err == nil {
		t.Fatal("scan-secrets MUST fail when master.key form leaks into debug.log")
	}

	var sf stringListFlag
	_ = sf.Set("a")
	_ = sf.Set("b")
	if sf.String() != "a,b" {
		t.Fatalf("stringListFlag=%q", sf.String())
	}

	for _, args := range [][]string{
		nil, {"bogus"}, {"cert"}, {"pick-ip"}, {"run-main"}, {"run-acme"},
		{"rotate-master"}, {"verify-restart"}, {"scan-secrets"},
	} {
		if err := runMain(t.Context(), args, io.Discard); err == nil {
			t.Errorf("expected CLI error for %v", args)
		}
	}
}

func TestKeysParseDSDelvUnboundAndDNSUpdateHelpers(t *testing.T) {
	dsOut := `alg13.keys.test. IN DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
alg13.keys.test. IN DS 12345 13 4 FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210
`
	parsed, err := parseDSFromKeyOutput(dsOut)
	if err != nil || len(parsed) != 2 || parsed[0].Tag != 12345 || parsed[1].DigestType != 4 {
		t.Fatalf("parseDSFromKeyOutput: err=%v parsed=%+v", err, parsed)
	}
	if err := assertDSMatches("alg13.keys.test", 12345, parsed, parsed); err != nil {
		t.Fatalf("assertDSMatches: %v", err)
	}
	if err := assertDSMatches("alg13.keys.test", 9999, parsed, parsed); err == nil {
		t.Fatal("expected mismatch error for wrong key_tag")
	}
	if _, err := parseDSFromKeyOutput("; comment only\n"); err == nil {
		t.Fatal("expected error for empty DS output")
	}

	if got := formatDelvAnchors("alg13.keys.test.", parsed); !strings.Contains(got, "static-ds 12345 13 2") {
		t.Fatalf("unexpected delv anchors: %s", got)
	}
	if got := formatUnboundConfig(5353, "127.0.0.1:2053", map[string][]dsEntry{"alg13.keys.test": parsed}); !strings.Contains(got, "stub-addr: 127.0.0.1@2053") {
		t.Fatalf("unexpected unbound config: %s", got)
	}
	if err := judgeDelvOutput("; fully validated\nwww.alg13.keys.test. 300 IN A 198.51.100.13\n", delvCase{wantValue: "198.51.100.13"}); err != nil {
		t.Fatal(err)
	}
	if err := judgeDelvOutput("; fully validated\n;-$NXDOMAIN\n", delvCase{wantNXDomain: true}); err != nil {
		t.Fatal(err)
	}
	if err := judgeDelvOutput("; fully validated\n;-$NXRRSET\n", delvCase{wantNoData: true}); err != nil {
		t.Fatal(err)
	}
	if err := judgeDelvOutput("; unsigned answer\n", delvCase{wantValue: "198.51.100.13"}); err == nil {
		t.Fatal("expected unsigned answer failure")
	}

	for _, alg := range []struct {
		alg dns.TSIGAlgorithm
		sz  int
	}{
		{dns.TSIGHMACSHA256, 32},
		{dns.TSIGHMACSHA512, 64},
	} {
		wire, err := buildSignedDNSUpdate(0x1234, "alg13.keys.test.", []updateOp{
			{Name: "dyn.alg13.keys.test.", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Text: `"ok"`},
		}, tsigOpts{
			KeyName:   "k1.alg13.keys.test.",
			Algorithm: alg.alg,
			Secret:    bytes.Repeat([]byte{0x33}, alg.sz),
			SignTime:  time.Now().UTC(),
		})
		if err != nil || len(wire) < 20 {
			t.Fatalf("buildSignedDNSUpdate(%v): err=%v len=%d", alg.alg, err, len(wire))
		}
		var m dns.Message
		if err := m.Unpack(wire); err != nil || !m.HasTSIG() {
			t.Fatalf("unpack signed DNS update: err=%v hasTSIG=%t", err, m.HasTSIG())
		}
	}

	h := http.Header{}
	if err := assertNoCacheHeaders("empty", h); err == nil {
		t.Fatal("expected header error")
	}
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	if err := assertNoCacheHeaders("ok", h); err != nil {
		t.Fatal(err)
	}
}

type mockDNSState struct {
	mu          sync.Mutex
	aRecords    map[string]string
	txtRecords  map[string]string
	updateRCode func(q *dns.Message) dns.RCode
}

func startMockDNSStack(t *testing.T, certPtr *atomic.Pointer[tls.Certificate], st *mockDNSState) (dnsAddr, dotAddr, doqAddr string) {
	t.Helper()

	buildReply := func(reqWire []byte) []byte {
		var q dns.Message
		if err := q.Unpack(reqWire); err != nil || !q.HasQuestion {
			return nil
		}
		buf := make([]byte, 4096)
		var b dns.Builder
		if q.Header.Opcode == dns.OpcodeUpdate {
			rc := dns.RCodeNoError
			if st.updateRCode != nil {
				rc = st.updateRCode(&q)
			}
			b.Reset(buf, dns.Header{ID: q.Header.ID, Response: true, Opcode: dns.OpcodeUpdate, RCode: rc})
			_ = b.AddQuestion(q.Question)
			wire, _ := b.Finish()
			return append([]byte(nil), wire...)
		}

		q0 := q.Question
		qn := strings.ToLower(q0.Name.String())
		rc := dns.RCodeNoError
		if strings.HasPrefix(qn, "nonexistent.") {
			rc = dns.RCodeNXDomain
		}
		b.Reset(buf, dns.Header{
			ID:                 q.Header.ID,
			Response:           true,
			Authoritative:      true,
			RecursionDesired:   q.Header.RecursionDesired,
			RecursionAvailable: true,
			AuthenticData:      true,
			RCode:              rc,
		})
		_ = b.AddQuestion(q0)
		st.mu.Lock()
		aVal := st.aRecords[qn]
		txtVal := st.txtRecords[qn]
		st.mu.Unlock()
		if rc == dns.RCodeNoError && q0.Type == dns.TypeA && aVal != "" {
			rdata, _ := dns.ParseData(dns.TypeA, aVal, q0.Name)
			_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q0.Name, Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, Data: rdata})
			_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q0.Name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, Data: []byte{0, 1, 13, 3, 0, 0, 1, 44, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1}})
		} else if rc == dns.RCodeNoError && q0.Type == dns.TypeTXT && txtVal != "" {
			rdata, _ := dns.ParseData(dns.TypeTXT, txtVal, q0.Name)
			_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q0.Name, Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: rdata})
		}
		wire, _ := b.Finish()
		return append([]byte(nil), wire...)
	}

	// Bind UDP + TCP on the same port!
	port, err := pickFreePort(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr = fmt.Sprintf("127.0.0.1:%d", port)
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", dnsAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if rep := buildReply(buf[:n]); len(rep) > 0 {
				_, _ = pc.WriteTo(rep, addr)
			}
		}
	}()

	tcpLn, err := lc.Listen(t.Context(), "tcp", dnsAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })
	serveTCP := func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				for {
					var lb [2]byte
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					q := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
					if _, err := io.ReadFull(conn, q); err != nil {
						return
					}
					rep := buildReply(q)
					binary.BigEndian.PutUint16(lb[:], uint16(len(rep)&0xffff))
					_, _ = conn.Write(lb[:])
					_, _ = conn.Write(rep)
				}
			}(c)
		}
	}
	go serveTCP(tcpLn)

	rawDoTLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dotLn := tls.NewListener(rawDoTLn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"dot"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certPtr.Load(), nil
		},
	})
	t.Cleanup(func() { _ = dotLn.Close() })
	dotAddr = dotLn.Addr().String()
	go serveTCP(dotLn)

	ql, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"doq"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certPtr.Load(), nil
		},
	}, &quic.Config{MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ql.Close() })
	doqAddr = ql.Addr().String()
	go func() {
		for {
			conn, err := ql.Accept(t.Context())
			if err != nil {
				return
			}
			go func(qc *quic.Conn) {
				for {
					st, err := qc.AcceptStream(t.Context())
					if err != nil {
						return
					}
					go func(s *quic.Stream) {
						defer func() { _ = s.Close() }()
						var lb [2]byte
						if _, err := io.ReadFull(s, lb[:]); err != nil {
							return
						}
						q := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
						if _, err := io.ReadFull(s, q); err != nil {
							return
						}
						rep := buildReply(q)
						binary.BigEndian.PutUint16(lb[:], uint16(len(rep)&0xffff))
						_, _ = s.Write(lb[:])
						_, _ = s.Write(rep)
					}(st)
				}
			}(conn)
		}
	}()

	return dnsAddr, dotAddr, doqAddr
}

func TestKeysEndToEndSubcommandsAgainstMocks(t *testing.T) {
	pkiDir := filepath.Join(t.TempDir(), "pki")
	if err := generateTestPKI(pkiDir, []string{"ns1", "ns2", "acme1.keys.test", "localhost", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	caCertPath := filepath.Join(pkiDir, "ca.crt")
	caKeyPath := filepath.Join(pkiDir, "ca.key")

	initCertRaw, _ := os.ReadFile(filepath.Join(pkiDir, "server.crt"))
	initKeyRaw, _ := os.ReadFile(filepath.Join(pkiDir, "server.key"))
	initPair, err := tls.X509KeyPair(initCertRaw, initKeyRaw)
	if err != nil {
		t.Fatal(err)
	}
	initLeaf, _ := x509.ParseCertificate(initPair.Certificate[0])
	initFP := certSHA256Fingerprint(initLeaf)

	var activeCert atomic.Pointer[tls.Certificate]
	activeCert.Store(&initPair)

	// Shared mock DNSSEC key for export/decrypt checks.
	mockEC, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mockECDER, _ := x509.MarshalPKCS8PrivateKey(mockEC)
	mockPlainPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mockECDER}))
	mockCSRKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mockCSRKeyDER, _ := x509.MarshalPKCS8PrivateKey(mockCSRKey)
	mockCSRKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mockCSRKeyDER})
	mockCSRDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "ns1"},
		DNSNames: []string{"ns1", "localhost"},
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"),
		},
	}, mockCSRKey)
	mockCSRPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: mockCSRDER}))

	algMap := map[string]struct {
		alg uint8
		tag uint16
	}{
		"alg13.keys.test":  {13, 10013},
		"alg14.keys.test":  {14, 10014},
		"alg15.keys.test":  {15, 10015},
		"alg16.keys.test":  {16, 10016},
		"alg8.keys.test":   {8, 10008},
		"encpem.keys.test": {13, 10099},
	}

	dnsState := &mockDNSState{
		aRecords: map[string]string{
			"acme1.keys.test.":      "172.20.0.50",
			"www.alg13.keys.test.":  "198.51.100.13",
			"www.alg14.keys.test.":  "198.51.100.14",
			"www.alg15.keys.test.":  "198.51.100.15",
			"www.alg16.keys.test.":  "198.51.100.16",
			"www.alg8.keys.test.":   "198.51.100.8",
			"www.encpem.keys.test.": "198.51.100.99",
		},
		txtRecords: map[string]string{
			"upd1.alg13.keys.test.": `"bind-conf-ok"`,
			"dyn.alg13.keys.test.":  `"rotated-live-ok"`,
		},
	}
	var updCallCount atomic.Int32
	dnsState.updateRCode = func(q *dns.Message) dns.RCode {
		// Sequence: #1 bind_conf OK, #2 sha512 OK, #3 blocked rule REFUSED, #4 old secret NOTAUTH,
		// #5 rotated secret OK, #6 post-restart old secret NOTAUTH, #7 post-restart new secret OK!
		n := updCallCount.Add(1)
		switch n {
		case 2:
			dnsState.mu.Lock()
			dnsState.txtRecords["upd2.alg13.keys.test."] = `"base64-sha512-ok"`
			dnsState.mu.Unlock()
			return dns.RCodeNoError
		case 3:
			return dns.RCodeRefused
		case 4, 6:
			return dns.RCodeNotAuth
		case 7:
			dnsState.mu.Lock()
			dnsState.txtRecords["dyn.alg13.keys.test."] = `"post-restart-ok"`
			dnsState.mu.Unlock()
			return dns.RCodeNoError
		default:
			return dns.RCodeNoError
		}
	}

	dnsAddr, dotAddr, doqAddr := startMockDNSStack(t, &activeCert, dnsState)

	var (
		mu             sync.Mutex
		reauthed       = false
		dnssecImported = map[string]bool{}
		curTLSSrc      = "file"
		curTLSFP       = initFP
		curMasterFP    = "aaaa0000bbbb1111"
		tsigRotated    = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x77}, 32))
		permPassVal    = "MockPermPass-12345"
		rightEncPass   = ""
	)

	makeNodeHandler := func(isFullMCP bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, hasTok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			cookie := ""
			if c, err := r.Cookie(sessionCookieName); err == nil {
				cookie = c.Value
			}

			if r.URL.Path == "/dns-query" {
				qWire, _ := io.ReadAll(r.Body)
				var q dns.Message
				_ = q.Unpack(qWire)
				buf := make([]byte, 4096)
				var b dns.Builder
				b.Reset(buf, dns.Header{ID: q.Header.ID, Response: true, Authoritative: true})
				_ = b.AddQuestion(q.Question)
				rdata, _ := dns.ParseData(dns.TypeA, "198.51.100.13", q.Question.Name)
				_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: q.Question.Name, Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, Data: rdata})
				rep, _ := b.Finish()
				w.Header().Set("Content-Type", "application/dns-message")
				_, _ = w.Write(rep)
				return
			}

			if r.URL.Path == "/mcp" {
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
					Params map[string]any  `json:"params"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				writeRes := func(noCache bool, res any) {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Cache-Control", "no-store")
					if noCache {
						w.Header().Set("Pragma", "no-cache")
					}
					b := mustJSON(t, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
					_, _ = w.Write(b)
				}
				writeTool := func(isErr, noCache bool, text string) {
					writeRes(noCache, map[string]any{"isError": isErr, "content": []map[string]any{{"type": "text", "text": text}}})
				}
				if req.Method == "tools/list" {
					names := []string{"list_zones", "list_dnssec_keys", "list_tsig_keys", "import_dnssec_key"}
					if isFullMCP {
						names = append(names, "export_dnssec_key", "export_tsig_key", "export_tls_key")
					}
					var list []map[string]any
					for _, n := range names {
						list = append(list, map[string]any{"name": n})
					}
					writeRes(false, map[string]any{"tools": list})
					return
				}
				name, _ := req.Params["name"].(string)
				args, _ := req.Params["arguments"].(map[string]any)
				if tok == "tok-reg" || tok == "tok-ed-nokeys" || tok == "tok-ve" {
					writeTool(true, false, `{"code":"forbidden"}`)
					return
				}
				if tok == "tok-t2" {
					if name == "list_dnssec_keys" {
						writeTool(false, false, `{"items":[]}`)
						return
					}
					writeTool(true, false, `{"code":"not_found"}`)
					return
				}
				if !isFullMCP && strings.HasPrefix(name, "export_") {
					writeTool(true, false, `{"code":"forbidden"}`)
					return
				}
				switch name {
				case "import_dnssec_key":
					z, _ := args["zone"].(string)
					mu.Lock()
					dnssecImported[z] = true
					mu.Unlock()
					writeTool(false, false, `{"state":"active"}`)
				case "export_dnssec_key":
					pass, _ := args["passphrase"].(string)
					enc, _ := dnssec.EncryptPKCS8PEM(mockECDER, []byte(pass))
					b := mustJSON(t, map[string]any{"private_key": string(enc)})
					writeTool(false, true, string(b))
				default:
					writeTool(false, false, `{}`)
				}
				return
			}

			// REST routes
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/status":
				_, _ = io.WriteString(w, `{"status":"ok"}`)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
				var body struct {
					Username string `json:"username"`
					Password string `json:"password"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "sess-" + body.Username, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				_, _ = io.WriteString(w, `{"must_change_password":false}`)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session/reauthenticate":
				var body struct {
					Password string `json:"password"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body.Password != permPassVal {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = io.WriteString(w, `{"code":"invalid_credentials"}`)
					return
				}
				mu.Lock()
				reauthed = true
				mu.Unlock()
				_, _ = io.WriteString(w, `{"reauthenticated_until":"2099-01-01T00:00:00Z"}`)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
				var body struct {
					Name string `json:"name"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				tokVal := "tok-full"
				switch body.Name {
				case "keys-reg-admin":
					tokVal = "tok-reg"
				case "keys-mgr-admin":
					tokVal = "tok-mgr"
				case "ed-no-keys":
					tokVal = "tok-ed-nokeys"
				case "ve-keys":
					tokVal = "tok-ve"
				case "t2-full":
					tokVal = "tok-t2"
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprintf(w, `{"token":{"id":"t1","version":"v1"},"secret":%q}`, tokVal)
			case r.Method == http.MethodPost && (r.URL.Path == "/api/v1/zones" || r.URL.Path == "/api/v1/users" || strings.HasSuffix(r.URL.Path, "/views")):
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{}`)
			case r.Method == http.MethodPut && (strings.Contains(r.URL.Path, "/rrsets/") || strings.Contains(r.URL.Path, "/permissions/")):
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{}`)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
				parts := strings.Split(r.URL.Path, "/")
				z := parts[4]
				info := algMap[z]
				mu.Lock()
				imp := dnssecImported[z]
				mu.Unlock()
				w.Header().Set("ETag", `"v1"`)
				if !imp {
					_, _ = io.WriteString(w, `{"state":"unsigned","version":"v1","keys":[],"ds":[]}`)
					return
				}
				d256 := strings.Repeat(fmt.Sprintf("%02x", info.alg), 32)
				d384 := strings.Repeat(fmt.Sprintf("%02x", info.alg+1), 48)
				_, _ = fmt.Fprintf(w, `{"state":"active","version":"v2","keys":[{"id":"0000000000000001","key_tag":%d,"algorithm":%d,"state":"active","private_status":"present"}],"ds":[{"key_tag":%d,"algorithm":%d,"digest_type":2,"digest":%q},{"key_tag":%d,"algorithm":%d,"digest_type":4,"digest":%q}]}`,
					info.tag, info.alg, info.tag, info.alg, d256, info.tag, info.alg, d384)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/keys/import"):
				if hasTok && tok == "tok-reg" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				parts := strings.Split(r.URL.Path, "/")
				z := parts[4]
				var body struct {
					Passphrase string `json:"passphrase"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if z == "encpem.keys.test" {
					mu.Lock()
					wantP := rightEncPass
					mu.Unlock()
					if body.Passphrase != wantP {
						w.WriteHeader(http.StatusUnprocessableEntity)
						_, _ = io.WriteString(w, `{"code":"invalid_request"}`)
						return
					}
				}
				mu.Lock()
				dnssecImported[z] = true
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"state":"active"}`)
			case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/dnssec/keys/") && strings.HasSuffix(r.URL.Path, "/export"):
				if hasTok && tok == "tok-mgr" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if !hasTok {
					mu.Lock()
					ok := reauthed
					mu.Unlock()
					if !ok {
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"code":"reauth_required"}`)
						return
					}
				}
				var body struct {
					Format     string `json:"format"`
					Passphrase string `json:"passphrase"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Pragma", "no-cache")
				switch body.Format {
				case "pkcs8_encrypted_pem":
					mu.Lock()
					rightEncPass = body.Passphrase
					mu.Unlock()
					enc, _ := dnssec.EncryptPKCS8PEM(mockECDER, []byte(body.Passphrase))
					b := mustJSON(t, map[string]any{"private_key": string(enc)})
					_, _ = w.Write(b)
				case "bind_private":
					pub := "alg13.keys.test. IN DNSKEY 257 3 13 AAAA\n"
					b := mustJSON(t, map[string]any{"private_key": "Private-key-format: v1.3\nAlgorithm: 13\nPrivateKey: CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\n", "public_key": pub})
					_, _ = w.Write(b)
				default:
					b := mustJSON(t, map[string]any{"private_key": mockPlainPEM})
					_, _ = w.Write(b)
				}
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tsig-keys"):
				if hasTok && (tok == "tok-reg" || tok == "tok-ed-nokeys" || tok == "tok-ve") {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				var body struct {
					Name     string `json:"name"`
					Secret   string `json:"secret"`
					BindConf string `json:"bind_conf"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				sec := body.Secret
				name := body.Name
				if body.BindConf != "" {
					name = "dynbind"
					if idx := strings.Index(body.BindConf, `secret "`); idx >= 0 {
						rest := body.BindConf[idx+8:]
						sec, _, _ = strings.Cut(rest, `"`)
					}
				}
				w.WriteHeader(http.StatusCreated)
				b := mustJSON(t, map[string]any{
					"tsig_key": map[string]any{"id": "0000000000000010", "name": name, "key_name": name + ".alg13.keys.test", "algorithm": "hmac-sha256", "version": "0000000000000011"},
					"secret":   sec,
				})
				_, _ = w.Write(b)
			case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/tsig-keys/"):
				if hasTok && tok == "tok-reg" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.Header.Get("If-Match") == `"0000000000000001"` {
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
				_, _ = io.WriteString(w, `{"allow_transfer_eligible":false,"version":"0000000000000012"}`)
			case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/tsig-keys/") && strings.HasSuffix(r.URL.Path, "/rotate"):
				if hasTok && tok == "tok-reg" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Pragma", "no-cache")
				b := mustJSON(t, map[string]any{
					"tsig_key": map[string]any{"id": "0000000000000010", "name": "dynbind", "key_name": "dynbind.alg13.keys.test", "version": "0000000000000013"},
					"secret":   tsigRotated,
				})
				_, _ = w.Write(b)
			case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/tsig-keys/"):
				if hasTok && tok == "tok-reg" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/tsig-keys/") && strings.HasSuffix(r.URL.Path, "/export"):
				if hasTok && tok == "tok-t2" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if hasTok && tok == "tok-mgr" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if !hasTok {
					mu.Lock()
					ok := reauthed
					mu.Unlock()
					if !ok {
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"code":"reauth_required"}`)
						return
					}
				}
				var req struct {
					Format string `json:"format"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Pragma", "no-cache")
				if req.Format == "bind_conf" {
					conf := fmt.Sprintf("key \"dynbind.alg13.keys.test.\" {\n\talgorithm hmac-sha256;\n\tsecret %q;\n};\n", tsigRotated)
					b := mustJSON(t, map[string]any{"bind_conf": conf})
					_, _ = w.Write(b)
				} else {
					b := mustJSON(t, map[string]any{"secret": tsigRotated})
					_, _ = w.Write(b)
				}
			case r.Method == http.MethodGet && (r.URL.Path == "/api/v1/keys" || r.URL.Path == "/api/v1/keys/dnssec" || r.URL.Path == "/api/v1/keys/tsig"):
				_, _ = io.WriteString(w, `{"items":[]}`)
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/keys/tls":
				mu.Lock()
				src, fp := curTLSSrc, curTLSFP
				mu.Unlock()
				_, _ = fmt.Fprintf(w, `{"source":%q,"present":true,"sha256_fingerprint":%q}`, src, fp)
			case r.Method == http.MethodPut && r.URL.Path == "/api/v1/keys/tls/certificate":
				if hasTok && tok == "tok-reg" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				var body struct {
					CertPEM     string `json:"cert_pem"`
					KeyPEM      string `json:"key_pem"`
					Passphrase  string `json:"passphrase"`
					CompleteCSR bool   `json:"complete_csr"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				var keyPEM []byte
				if body.CompleteCSR {
					keyPEM = mockCSRKeyPEM
				} else {
					der, derr := dnssec.DecryptPKCS8PEM([]byte(body.KeyPEM), []byte(body.Passphrase))
					if derr != nil {
						w.WriteHeader(http.StatusUnprocessableEntity)
						return
					}
					keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
				}
				pair, perr := tls.X509KeyPair([]byte(body.CertPEM), keyPEM)
				if perr != nil {
					w.WriteHeader(http.StatusUnprocessableEntity)
					return
				}
				leafC, _ := x509.ParseCertificate(pair.Certificate[0])
				fp := certSHA256Fingerprint(leafC)
				activeCert.Store(&pair)
				mu.Lock()
				curTLSSrc = "managed"
				curTLSFP = fp
				mu.Unlock()
				_, _ = fmt.Fprintf(w, `{"tls":{"source":"managed","sha256_fingerprint":%q,"pending_csr":null},"warnings":[]}`, fp)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/keys/tls/csr":
				if hasTok && tok == "tok-reg" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusCreated)
				b := mustJSON(t, map[string]any{"csr_pem": mockCSRPEM})
				_, _ = w.Write(b)
			case r.Method == http.MethodPost && (r.URL.Path == "/api/v1/keys/tls/acme/renew" || r.URL.Path == "/api/v1/keys/tls/acme/roll-account-key"):
				if hasTok && tok == "tok-reg" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusConflict)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/keys/tls/export":
				if hasTok && tok == "tok-mgr" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if !hasTok {
					mu.Lock()
					ok := reauthed
					mu.Unlock()
					if !ok {
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"code":"reauth_required"}`)
						return
					}
				}
				var body struct {
					Format     string `json:"format"`
					Passphrase string `json:"passphrase"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Pragma", "no-cache")
				if body.Format == "pkcs8_encrypted_pem" {
					enc, _ := dnssec.EncryptPKCS8PEM(mockECDER, []byte(body.Passphrase))
					b := mustJSON(t, map[string]any{"private_key_pem": string(enc)})
					_, _ = w.Write(b)
				} else {
					b := mustJSON(t, map[string]any{"private_key_pem": mockPlainPEM})
					_, _ = w.Write(b)
				}
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/keys/system":
				mu.Lock()
				fp := curMasterFP
				mu.Unlock()
				_, _ = fmt.Fprintf(w, `{"master_key":{"fingerprint":%q,"encrypted_secrets":10}}`, fp)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/keys/system/generate-secret":
				if hasTok && tok == "tok-reg" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Pragma", "no-cache")
				raw := bytes.Repeat([]byte{0x6c}, 32)
				b := mustJSON(t, map[string]any{"hex": hex.EncodeToString(raw), "base64": base64.StdEncoding.EncodeToString(raw), "length_bytes": 32})
				_, _ = w.Write(b)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/keys/system/rotate-master-key":
				if hasTok && tok == "tok-reg" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if !hasTok {
					mu.Lock()
					ok := reauthed
					mu.Unlock()
					if !ok && cookie != "" {
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"code":"reauth_required"}`)
						return
					}
				}
				var body struct {
					Force bool `json:"force"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if !body.Force {
					w.WriteHeader(http.StatusUnprocessableEntity)
					return
				}
				mu.Lock()
				curMasterFP = "cccc2222dddd3333"
				fp := curMasterFP
				mu.Unlock()
				_, _ = fmt.Fprintf(w, `{"fingerprint":%q,"encrypted_secrets":10}`, fp)
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/audit":
				if r.URL.Query().Get("cursor") == "" {
					_, _ = io.WriteString(w, `{"items":[{"action":"session.reauthenticate"},{"action":"dnssec.import"},{"action":"dnssec.export"},{"action":"tsig_key.import"},{"action":"tsig_key.update"},{"action":"tsig_key.rotate"}],"next_cursor":"page2"}`)
				} else {
					_, _ = io.WriteString(w, `{"items":[{"action":"tsig_key.export"},{"action":"tls.install"},{"action":"tls.generate_csr"},{"action":"tls.export"},{"action":"system.generate_secret"},{"action":"system.rotate_master_key"}],"next_cursor":null}`)
				}
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/access-log":
				_, _ = io.WriteString(w, `{"items":[]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
	}

	ns1URL, _ := startDynamicTLSHTTPServer(t, makeNodeHandler(true), &activeCert)
	ns2URL, _ := startDynamicTLSHTTPServer(t, makeNodeHandler(false), &activeCert)

	// Mock BIND tools & Unbound runner for unit tests.
	origExec := toolExec
	origUB := unboundRunner
	t.Cleanup(func() {
		toolExec = origExec
		unboundRunner = origUB
	})
	toolExec = func(_ context.Context, name string, args ...string) (string, error) {
		switch name {
		case "dnssec-keygen":
			dir := args[1]
			zone := args[len(args)-1]
			info := algMap[zone]
			base := fmt.Sprintf("K%s.+%03d+%05d", zone, info.alg, info.tag)
			_ = os.WriteFile(filepath.Join(dir, base+".key"), []byte(fmt.Sprintf("%s. IN DNSKEY 257 3 %d AAAA\n", zone, info.alg)), 0o600)
			_ = os.WriteFile(filepath.Join(dir, base+".private"), []byte(fmt.Sprintf("Private-key-format: v1.3\nAlgorithm: %d\nPrivateKey: DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=\n", info.alg)), 0o600)
			return base + "\n", nil
		case "dnssec-dsfromkey":
			keyPath := args[len(args)-1]
			base := filepath.Base(keyPath)
			z := strings.TrimPrefix(base, "K")
			z, _, _ = strings.Cut(z, ".+")
			info := algMap[z]
			if args[1] == "SHA-256" {
				return fmt.Sprintf("%s. IN DS %d %d 2 %s\n", z, info.tag, info.alg, strings.Repeat(fmt.Sprintf("%02x", info.alg), 32)), nil
			}
			return fmt.Sprintf("%s. IN DS %d %d 4 %s\n", z, info.tag, info.alg, strings.Repeat(fmt.Sprintf("%02x", info.alg+1), 48)), nil
		case "delv":
			qname := args[len(args)-3]
			qtype := args[len(args)-1]
			switch {
			case strings.HasPrefix(qname, "nonexistent."):
				return "; fully validated\n;-$NXDOMAIN\n", nil
			case qtype == "TXT":
				return "; fully validated\n;-$NXRRSET\n", nil
			default:
				dnsState.mu.Lock()
				ip := dnsState.aRecords[strings.ToLower(qname)]
				dnsState.mu.Unlock()
				return "; fully validated\n" + qname + " 300 IN A " + ip + "\n", nil
			}
		default:
			return "", fmt.Errorf("unexpected tool %s", name)
		}
	}
	unboundRunner = func(_ context.Context, _, _ string, _ map[string][]dsEntry) (string, func(), error) {
		return dnsAddr, func() {}, nil
	}

	statePath := filepath.Join(t.TempDir(), "state.json")
	logExportDir := filepath.Join(t.TempDir(), "logs-export")
	var out bytes.Buffer

	if err := runMain(t.Context(), []string{
		"run-main",
		"-ns1-url", ns1URL,
		"-ns2-url", ns2URL,
		"-ns1-dns", dnsAddr,
		"-ns2-dns", dnsAddr,
		"-ns1-dot", dotAddr,
		"-ns1-doq", doqAddr,
		"-ca", caCertPath,
		"-ca-key", caKeyPath,
		"-boot-pass", "MockBootPass-12345",
		"-perm-pass", permPassVal,
		"-acme1-ip", "172.20.0.50",
		"-state-out", statePath,
	}, &out); err != nil {
		t.Fatalf("run-main mock: %v\n%s", err, out.String())
	}

	if err := runMain(t.Context(), []string{
		"rotate-master",
		"-ns1-url", ns1URL,
		"-ca", caCertPath,
		"-state", statePath,
	}, &out); err != nil {
		t.Fatalf("rotate-master mock: %v\n%s", err, out.String())
	}

	if err := runMain(t.Context(), []string{
		"verify-restart",
		"-ns1-url", ns1URL,
		"-ns2-url", ns2URL,
		"-ns1-dns", dnsAddr,
		"-ns1-dot", dotAddr,
		"-ns1-doq", doqAddr,
		"-ca", caCertPath,
		"-state", statePath,
		"-log-dir", logExportDir,
	}, &out); err != nil {
		t.Fatalf("verify-restart mock: %v\n%s", err, out.String())
	}
}

func TestKeysACMEAgainstMockServers(t *testing.T) {
	pkiDir := filepath.Join(t.TempDir(), "pki")
	if err := generateTestPKI(pkiDir, []string{"acme1.keys.test", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	caCertPath := filepath.Join(pkiDir, "ca.crt")
	caKeyPath := filepath.Join(pkiDir, "ca.key")

	leafA0, _ := generateLeafCert(caCertPath, caKeyPath, "acme1.keys.test", []string{"acme1.keys.test", "127.0.0.1"})
	leafA1, _ := generateLeafCert(caCertPath, caKeyPath, "acme1.keys.test", []string{"acme1.keys.test", "127.0.0.1"})
	leafA2, _ := generateLeafCert(caCertPath, caKeyPath, "acme1.keys.test", []string{"acme1.keys.test", "127.0.0.1"})
	pA0, _ := tls.X509KeyPair([]byte(leafA0.ChainPEM), []byte(leafA0.PlainKeyPEM))
	pA1, _ := tls.X509KeyPair([]byte(leafA1.ChainPEM), []byte(leafA1.PlainKeyPEM))
	pA2, _ := tls.X509KeyPair([]byte(leafA2.ChainPEM), []byte(leafA2.PlainKeyPEM))

	var acmeCert atomic.Pointer[tls.Certificate]
	acmeCert.Store(&pA0)

	mockKey0, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mockKeyDER0, _ := x509.MarshalPKCS8PrivateKey(mockKey0)
	mockKey1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mockKeyDER1, _ := x509.MarshalPKCS8PrivateKey(mockKey1)
	caRaw, _ := os.ReadFile(caCertPath)

	var (
		mu       sync.Mutex
		curFP    = leafA0.Fingerprint
		curThumb = "thumb0000000000"
		rolled   = false
	)

	pebbleSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/roots/0" {
			_, _ = w.Write(caRaw)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer pebbleSrv.Close()

	bundlePath := filepath.Join(t.TempDir(), "pebble-ca.crt")
	var cb bytes.Buffer
	cb.Write(caRaw)
	_ = pem.Encode(&cb, &pem.Block{Type: "CERTIFICATE", Bytes: pebbleSrv.Certificate().Raw})
	if err := os.WriteFile(bundlePath, cb.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	acmeURL, hostPort := startDynamicTLSHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, hasTok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "sess-a", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			_, _ = io.WriteString(w, `{"must_change_password":false}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session/reauthenticate":
			_, _ = io.WriteString(w, `{"reauthenticated_until":"2099-01-01T00:00:00Z"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			var req struct {
				ManageKeys bool `json:"manage_keys"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			sec := "tok-acme-nokeys"
			if req.ManageKeys {
				sec = "tok-acme"
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"token":{"id":"t1","version":"v1"},"secret":%q}`, sec)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/keys/tls":
			mu.Lock()
			fp, th := curFP, curThumb
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"source":"acme","present":true,"sha256_fingerprint":%q,"acme":{"enabled":true,"account_url":"https://pebble/acct/1","account_key_thumbprint":%q}}`, fp, th)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/keys/tls/acme/renew":
			if hasTok && tok == "tok-acme-nokeys" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			mu.Lock()
			curFP = leafA1.Fingerprint
			mu.Unlock()
			acmeCert.Store(&pA1)
			_, _ = fmt.Fprintf(w, `{"source":"acme","sha256_fingerprint":%q}`, leafA1.Fingerprint)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/keys/tls/acme/roll-account-key":
			if hasTok && tok == "tok-acme-nokeys" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			mu.Lock()
			curThumb = "thumb1111111111"
			rolled = true
			mu.Unlock()
			_, _ = io.WriteString(w, `{"account_key_thumbprint":"thumb1111111111"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			mu.Lock()
			curFP = leafA2.Fingerprint
			mu.Unlock()
			acmeCert.Store(&pA2)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"isError":false,"content":[{"type":"text","text":"{\"source\":\"acme\"}"}]}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/keys/tls/export":
			var req struct {
				Format     string `json:"format"`
				Passphrase string `json:"passphrase"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			der := mockKeyDER0
			if rolled {
				der = mockKeyDER1
			}
			mu.Unlock()
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			var pemStr string
			if req.Format == "pkcs8_encrypted_pem" {
				enc, _ := dnssec.EncryptPKCS8PEM(der, []byte(req.Passphrase))
				pemStr = string(enc)
			} else {
				pemStr = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
			}
			b := mustJSON(t, map[string]any{"private_key_pem": pemStr})
			_, _ = w.Write(b)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/audit":
			_, _ = io.WriteString(w, `{"items":[{"action":"tls.acme_renew"},{"action":"tls.acme_roll_account_key"},{"action":"tls.export"}],"next_cursor":null}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/access-log":
			_, _ = io.WriteString(w, `{"items":[],"next_cursor":null}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}), &acmeCert)

	statePath := filepath.Join(t.TempDir(), "state.json")
	logDir := filepath.Join(t.TempDir(), "logs")
	if err := saveState(statePath, persistedState{Canaries: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{
		"run-acme",
		"-acme-url", acmeURL,
		"-acme-addr", hostPort,
		"-pebble-mgmt", pebbleSrv.URL,
		"-ca", bundlePath,
		"-boot-pass", "BootPass-123456",
		"-perm-pass", "PermPass-123456",
		"-state", statePath,
		"-log-dir", logDir,
	}, &out); err != nil {
		t.Fatalf("run-acme mock: %v\n%s", err, out.String())
	}
	// Verify both pre-roll and post-roll plaintext ACME account key canaries were persisted.
	stAfter, err := loadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, wantKey := range []string{"acme_account_key_before_plain", "acme_account_key_after_plain", "acme_account_key_after_enc"} {
		if stAfter.Canaries[wantKey] == "" {
			t.Fatalf("missing expected ACME canary %q in persisted state", wantKey)
		}
	}
}

func TestValidateTSIGBindConfAndPEMSecretFile(t *testing.T) {
	sec := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	valid := fmt.Sprintf("key \"dynbind.alg13.keys.test.\" {\n\talgorithm hmac-sha256;\n\tsecret %q;\n};\n", sec)
	if err := validateTSIGBindConfStanza(valid, "dynbind.alg13.keys.test.", "hmac-sha256", sec); err != nil {
		t.Fatalf("valid bind_conf rejected: %v", err)
	}
	if err := validateTSIGBindConfStanza("secret \""+sec+"\"", "dynbind.alg13.keys.test.", "hmac-sha256", sec); err == nil {
		t.Fatal("malformed bind_conf unexpectedly accepted")
	}

	// Verify loadSecretFileForms extracts interior base64 lines from PEM private key files.
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pemRaw := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	keyFile := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(keyFile, pemRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	forms, err := loadSecretFileForms("initial_server_key", keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if forms["initial_server_key_line_0"] == "" {
		t.Fatalf("expected PEM interior base64 line canary in %+v", forms)
	}
	logDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(logDir, "leak.log"), []byte("partial "+forms["initial_server_key_line_0"]+" end\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := scanLogsForSecrets([]string{logDir}, forms); err == nil {
		t.Fatal("expected PEM interior line leak detection")
	}
}
