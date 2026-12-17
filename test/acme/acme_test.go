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
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestGenerateTestPKIAndCLI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"cert", "-dir", dir}, &out); err != nil {
		t.Fatalf("cert subcommand: %v", err)
	}
	for _, f := range []string{"ca.crt", "server.crt", "server.key", "pebble.crt", "pebble.key", "pebble-config.json"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Size() == 0 {
			t.Fatalf("expected non-empty %s: err=%v", f, err)
		}
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	srvPEM, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCertChainAndSANs(srvPEM, caPEM, []string{"ns1", "ns2"}, time.Now()); err != nil {
		t.Fatalf("server cert should verify against test CA: %v", err)
	}
	if err := verifyCertChainAndSANs(srvPEM, caPEM, []string{"missing.example"}, time.Now()); err == nil {
		t.Fatal("expected error for missing SAN")
	}

	// Error paths in CLI dispatch.
	if err := runMain(t.Context(), nil, &out); err == nil {
		t.Fatal("expected usage error with no args")
	}
	if err := runMain(t.Context(), []string{"unknown"}, &out); err == nil {
		t.Fatal("expected error for unknown subcommand")
	}
	if err := runMain(t.Context(), []string{"cert"}, &out); err == nil {
		t.Fatal("expected error for missing -dir")
	}
	if err := runMain(t.Context(), []string{"setup"}, &out); err == nil {
		t.Fatal("expected error for missing setup flags")
	}
	if err := runMain(t.Context(), []string{"verify-cert"}, &out); err == nil {
		t.Fatal("expected error for missing verify-cert flags")
	}
	if err := runMain(t.Context(), []string{"negative"}, &out); err == nil {
		t.Fatal("expected error for missing negative flags")
	}
}

func TestBuildDNSUpdateAndTSIG(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	secret256 := bytes.Repeat([]byte{0x42}, 32)
	secret512 := bytes.Repeat([]byte{0x24}, 64)

	keyName, err := dns.ParseName("acme-key.acme.example.")
	if err != nil {
		t.Fatal(err)
	}
	dnsKey256, err := dns.NewTSIGKey(keyName, dns.TSIGHMACSHA256, secret256)
	if err != nil {
		t.Fatal(err)
	}
	dnsKey512, err := dns.NewTSIGKey(keyName, dns.TSIGHMACSHA512, secret512)
	if err != nil {
		t.Fatal(err)
	}

	ops := []updateRecordSpec{{
		Name:  "_acme-challenge.tsig.acme.example.",
		Type:  dns.TypeTXT,
		Class: dns.ClassIN,
		TTL:   60,
		Text:  `"token-value"`,
	}}

	// Valid SHA-256 signed DNS UPDATE must pass internal/dns VerifyTSIG and ParseUpdate.
	wire, err := buildDNSUpdate(0x1234, "acme.example.", ops, &tsigSignOptions{
		KeyName:   "acme-key.acme.example.",
		Algorithm: dns.TSIGHMACSHA256,
		Secret:    secret256,
		SignTime:  now,
		Fudge:     300,
	})
	if err != nil {
		t.Fatalf("buildDNSUpdate sha256: %v", err)
	}
	var msg dns.Message
	if err := msg.Unpack(wire); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if _, err := msg.VerifyTSIG(now, func(n dns.Name) *dns.TSIGKey {
		if n.Equal(keyName) {
			return dnsKey256
		}
		return nil
	}); err != nil {
		t.Fatalf("VerifyTSIG valid sha256: %v", err)
	}
	upd, err := dns.ParseUpdate(&msg)
	if err != nil || len(upd.Updates) != 1 {
		t.Fatalf("ParseUpdate: err=%v upd=%+v", err, upd)
	}

	// Valid SHA-512 signed DNS UPDATE.
	wire512, err := buildDNSUpdate(0x1235, "acme.example.", ops, &tsigSignOptions{
		KeyName:   "acme-key.acme.example.",
		Algorithm: dns.TSIGHMACSHA512,
		Secret:    secret512,
		SignTime:  now,
	})
	if err != nil {
		t.Fatalf("buildDNSUpdate sha512: %v", err)
	}
	var msg512 dns.Message
	if err := msg512.Unpack(wire512); err != nil {
		t.Fatal(err)
	}
	if _, err := msg512.VerifyTSIG(now, func(n dns.Name) *dns.TSIGKey { return dnsKey512 }); err != nil {
		t.Fatalf("VerifyTSIG valid sha512: %v", err)
	}

	// Tampered MAC must fail with TSIGBadSig.
	tampered, err := buildDNSUpdate(0x1236, "acme.example.", ops, &tsigSignOptions{
		KeyName:   "acme-key.acme.example.",
		Algorithm: dns.TSIGHMACSHA256,
		Secret:    secret256,
		SignTime:  now,
		TamperMAC: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var msgTamp dns.Message
	if err := msgTamp.Unpack(tampered); err != nil {
		t.Fatal(err)
	}
	if _, err := msgTamp.VerifyTSIG(now, func(n dns.Name) *dns.TSIGKey { return dnsKey256 }); !errors.Is(err, dns.TSIGBadSig) {
		t.Fatalf("tampered MAC err = %v, want TSIGBadSig", err)
	}

	// Out-of-window timestamp must fail with TSIGBadTime.
	oldWire, err := buildDNSUpdate(0x1237, "acme.example.", ops, &tsigSignOptions{
		KeyName:   "acme-key.acme.example.",
		Algorithm: dns.TSIGHMACSHA256,
		Secret:    secret256,
		SignTime:  now.Add(-400 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	var msgOld dns.Message
	if err := msgOld.Unpack(oldWire); err != nil {
		t.Fatal(err)
	}
	if _, err := msgOld.VerifyTSIG(now, func(n dns.Name) *dns.TSIGKey { return dnsKey256 }); !errors.Is(err, dns.TSIGBadTime) {
		t.Fatalf("old timestamp err = %v, want TSIGBadTime", err)
	}

	// Unsigned DNS UPDATE.
	unsigned, err := buildDNSUpdate(0x1238, "acme.example.", ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	var msgUnsigned dns.Message
	if err := msgUnsigned.Unpack(unsigned); err != nil {
		t.Fatal(err)
	}
	if msgUnsigned.HasTSIG() {
		t.Fatal("unsigned message should not have TSIG")
	}
}

func TestVerifyCertChainWrongCA(t *testing.T) {
	dir1 := filepath.Join(t.TempDir(), "pki1")
	dir2 := filepath.Join(t.TempDir(), "pki2")
	if err := generateTestPKI(dir1); err != nil {
		t.Fatal(err)
	}
	if err := generateTestPKI(dir2); err != nil {
		t.Fatal(err)
	}
	cert1, _ := os.ReadFile(filepath.Join(dir1, "server.crt"))
	ca2, _ := os.ReadFile(filepath.Join(dir2, "ca.crt"))
	if err := verifyCertChainAndSANs(cert1, ca2, []string{"ns1"}, time.Now()); err == nil {
		t.Fatal("cert signed by CA1 must not verify against CA2")
	}
	if err := verifyCertChainAndSANs([]byte("not-pem"), ca2, []string{"ns1"}, time.Now()); err == nil {
		t.Fatal("expected error for non-PEM cert")
	}
	if err := verifyCertChainAndSANs(cert1, []byte("not-pem"), []string{"ns1"}, time.Now()); err == nil {
		t.Fatal("expected error for non-PEM CA")
	}
}

func startMockDNS(t *testing.T, handler func(req *dns.Message) []byte) (udpAddr, tcpAddr string) {
	t.Helper()
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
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
			var m dns.Message
			if err := m.Unpack(buf[:n]); err != nil {
				continue
			}
			if resp := handler(&m); len(resp) > 0 {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()

	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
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
				var m dns.Message
				if err := m.Unpack(raw); err != nil {
					return
				}
				if resp := handler(&m); len(resp) > 0 {
					binary.BigEndian.PutUint16(lb[:], uint16(len(resp)&0xffff))
					_, _ = conn.Write(lb[:])
					_, _ = conn.Write(resp)
				}
			}(c)
		}
	}()
	return pc.LocalAddr().String(), ln.Addr().String()
}

func TestCertbotHooksAndSetupAndNegativeMocks(t *testing.T) {
	var (
		mu      sync.Mutex
		records []string
		ver     = "v1"
	)

	// Mock API server supporting session, password change, status, zones, tokens, tsig-keys, and rrsets.
	tsigSecretBytes := bytes.Repeat([]byte{0x5a}, 32)
	tsigSecretB64 := base64.StdEncoding.EncodeToString(tsigSecretBytes)
	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "sess1", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"username":"admin","must_change_password":true}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"username":"admin","must_change_password":false}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/status":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"state":"synchronized","peers_connected":1,"pending_batches":0}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"items":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"secret":"tok-acme-test"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones/acme.example/tsig-keys":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"tsig_key":{"key_name":"lego-tsig.acme.example"},"secret":"`+tsigSecretB64+`"}`)
		case strings.HasPrefix(r.URL.Path, "/api/v1/zones/acme.example/rrsets/"):
			if r.Header.Get("Authorization") == "Bearer tok-acme-test" &&
				!strings.HasSuffix(r.URL.Path, "/_acme-challenge.api/TXT") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if !strings.HasSuffix(r.URL.Path, "/_acme-challenge.api/TXT") {
				w.WriteHeader(http.StatusCreated)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			switch r.Method {
			case http.MethodGet:
				if len(records) == 0 {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				b, err := json.Marshal(struct {
					Records []string `json:"records"`
					Version string   `json:"version"`
				}{Records: records, Version: ver})
				if err == nil {
					_, _ = w.Write(b)
				}
			case http.MethodPut:
				var body struct {
					Records []string `json:"records"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				records = body.Records
				ver = "v2"
				w.WriteHeader(http.StatusOK)
			case http.MethodDelete:
				records = nil
				w.WriteHeader(http.StatusNoContent)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	// Write apiSrv's TLS cert as trusted CA.
	caPath := filepath.Join(t.TempDir(), "srv-ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: apiSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Mock DNS server handling both queries (returning current TXT records) and DNS UPDATE with TSIG.
	keyName, _ := dns.ParseName("lego-tsig.acme.example.")
	dnsKey, _ := dns.NewTSIGKey(keyName, dns.TSIGHMACSHA256, tsigSecretBytes)
	var (
		seenMu   sync.Mutex
		seenMACs = map[string]bool{}
	)
	udpAddr, tcpAddr := startMockDNS(t, func(m *dns.Message) []byte {
		var buf [4096]byte
		var b dns.Builder
		if m.Header.Opcode == dns.OpcodeUpdate {
			tsig, err := m.VerifyTSIG(time.Now(), func(n dns.Name) *dns.TSIGKey {
				if n.Equal(keyName) {
					return dnsKey
				}
				return nil
			})
			if errors.Is(err, dns.ErrNoTSIG) {
				b.Reset(buf[:], dns.Header{ID: m.Header.ID, Response: true, Opcode: dns.OpcodeUpdate, RCode: dns.RCodeRefused})
				out, _ := b.Finish()
				return out
			}
			if err != nil {
				b.Reset(buf[:], dns.Header{ID: m.Header.ID, Response: true, Opcode: dns.OpcodeUpdate, RCode: dns.RCodeNotAuth})
				out, _ := b.Finish()
				out, _ = tsig.Sign(out, time.Now())
				return out
			}
			stamp, _ := tsig.Stamp()
			seenMu.Lock()
			dup := seenMACs[string(stamp.Digest[:])]
			seenMACs[string(stamp.Digest[:])] = true
			seenMu.Unlock()
			if dup {
				_ = tsig.Repeated()
				b.Reset(buf[:], dns.Header{ID: m.Header.ID, Response: true, Opcode: dns.OpcodeUpdate, RCode: dns.RCodeNotAuth})
				out, _ := b.Finish()
				out, _ = tsig.Sign(out, time.Now())
				return out
			}
			upd, _ := dns.ParseUpdate(m)
			rcode := dns.RCodeNoError
			for _, op := range upd.Updates {
				if op.Type != dns.TypeTXT || !strings.HasPrefix(op.Name.Lower().String(), "_acme-challenge.tsig.acme.example") {
					rcode = dns.RCodeRefused
					break
				}
			}
			b.Reset(buf[:], dns.Header{ID: m.Header.ID, Response: true, Opcode: dns.OpcodeUpdate, RCode: rcode})
			out, _ := b.Finish()
			out, _ = tsig.Sign(out, time.Now())
			return out
		}

		// Regular DNS query.
		mu.Lock()
		cur := append([]string(nil), records...)
		mu.Unlock()
		b.Reset(buf[:], dns.Header{ID: m.Header.ID, Response: true, Authoritative: true, RCode: dns.RCodeNoError})
		_ = b.AddQuestion(m.Question)
		for _, txt := range cur {
			rdata, _ := dns.ParseData(dns.TypeTXT, txt, m.Question.Name)
			_ = b.AddRecord(dns.SectionAnswer, dns.Record{Name: m.Question.Name, Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 60, Data: rdata})
		}
		out, _ := b.Finish()
		return out
	})

	// Test setupACME end-to-end against mock API + DNS.
	credsPath := filepath.Join(t.TempDir(), "creds.json")
	if err := runMain(t.Context(), []string{
		"setup", "-ns1", apiSrv.URL, "-ns2", apiSrv.URL, "-ns2-dns", udpAddr,
		"-ca", caPath, "-user", "admin", "-pass", "TestPass123456", "-out", credsPath,
	}, io.Discard); err != nil {
		t.Fatalf("setup: %v", err)
	}

	// Test Certbot auth hook (two concurrent values for apex + wildcard) and cleanup hook.
	if err := runMain(t.Context(), []string{
		"hook-auth", "-api", apiSrv.URL, "-ns2-dns", udpAddr, "-ca", caPath,
		"-zone", "acme.example", "-token", "tok-acme-test", "-domain", "api.acme.example", "-validation", "val1",
	}, io.Discard); err != nil {
		t.Fatalf("hook-auth 1: %v", err)
	}
	if err := runMain(t.Context(), []string{
		"hook-auth", "-api", apiSrv.URL, "-ns2-dns", udpAddr, "-ca", caPath,
		"-zone", "acme.example", "-token", "tok-acme-test", "-domain", "api.acme.example", "-validation", "val2",
	}, io.Discard); err != nil {
		t.Fatalf("hook-auth 2: %v", err)
	}
	if err := runMain(t.Context(), []string{
		"hook-cleanup", "-api", apiSrv.URL, "-ns2-dns", udpAddr, "-ca", caPath,
		"-zone", "acme.example", "-token", "tok-acme-test", "-domain", "api.acme.example", "-validation", "val1",
	}, io.Discard); err != nil {
		t.Fatalf("hook-cleanup 1: %v", err)
	}
	if err := runMain(t.Context(), []string{
		"hook-cleanup", "-api", apiSrv.URL, "-ns2-dns", udpAddr, "-ca", caPath,
		"-zone", "acme.example", "-token", "tok-acme-test", "-domain", "api.acme.example", "-validation", "val2",
	}, io.Discard); err != nil {
		t.Fatalf("hook-cleanup 2: %v", err)
	}

	// Test verify-cert against a mock Pebble management server.
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pebble-root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "api.acme.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"api.acme.example", "*.api.acme.example"},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	leafPath := filepath.Join(t.TempDir(), "fullchain.pem")
	if err := os.WriteFile(leafPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	pebbleMgmt := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/roots/0" {
			_, _ = w.Write(rootPEM)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer pebbleMgmt.Close()
	pebbleCA := filepath.Join(t.TempDir(), "pebble-tls-ca.crt")
	_ = os.WriteFile(pebbleCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pebbleMgmt.Certificate().Raw}), 0o600)

	var out bytes.Buffer
	if err := runMain(t.Context(), []string{
		"verify-cert", "-cert", leafPath, "-pebble-mgmt", pebbleMgmt.URL, "-ca", pebbleCA,
		"-sans", "api.acme.example,*.api.acme.example", "-cleanup-fqdn", "_acme-challenge.api.acme.example.", "-dns", udpAddr,
	}, &out); err != nil {
		t.Fatalf("verify-cert: %v", err)
	}

	// Test negative checks subcommand against mock API + DNS.
	out.Reset()
	if err := runMain(t.Context(), []string{
		"negative", "-ns1", apiSrv.URL, "-ns1-dns-udp", udpAddr, "-ns1-dns-tcp", tcpAddr,
		"-ca", caPath, "-creds", credsPath,
	}, &out); err != nil {
		t.Fatalf("negative: %v", err)
	}

	// Verify TLS client helper rejects nonexistent CA file.
	if _, err := newHTTPClientWithCA(filepath.Join(t.TempDir(), "missing.crt"), time.Second); err == nil {
		t.Fatal("expected error for missing CA file")
	}
	// Verify empty CA uses insecure test client.
	hc, err := newHTTPClientWithCA("", time.Second)
	tr, ok := hc.Transport.(*http.Transport)
	if err != nil || !ok || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("newHTTPClientWithCA empty: err=%v", err)
	}
}

func TestWaitForDNSValueCleanup(t *testing.T) {
	var (
		mu    sync.Mutex
		rcode = dns.RCodeNoError
		txts  = []string{`"still-present"`}
	)
	udpAddr, _ := startMockDNS(t, func(m *dns.Message) []byte {
		mu.Lock()
		rc := rcode
		cur := append([]string(nil), txts...)
		mu.Unlock()
		var buf [4096]byte
		var b dns.Builder
		b.Reset(buf[:], dns.Header{ID: m.Header.ID, Response: true, Authoritative: true, RCode: rc})
		_ = b.AddQuestion(m.Question)
		for _, txt := range cur {
			rdata, _ := dns.ParseData(dns.TypeTXT, txt, m.Question.Name)
			_ = b.AddRecord(dns.SectionAnswer, dns.Record{
				Name:  m.Question.Name,
				Type:  dns.TypeTXT,
				Class: dns.ClassIN,
				TTL:   60,
				Data:  rdata,
			})
		}
		out, _ := b.Finish()
		return out
	})

	const fqdn = "_acme-challenge.api.acme.example."

	// Must FAIL when wantPresent=false and wantQuoted="" if a TXT record is still served under NOERROR.
	if err := waitForDNSValue(t.Context(), udpAddr, fqdn, "", false, 150*time.Millisecond); err == nil {
		t.Fatal("waitForDNSValue(..., \"\", false) unexpectedly succeeded while TXT record was still present under NOERROR")
	}

	// Must FAIL when server returns SERVFAIL even with empty answer section.
	mu.Lock()
	rcode = dns.RCodeServFail
	txts = nil
	mu.Unlock()
	if err := waitForDNSValue(t.Context(), udpAddr, fqdn, "", false, 150*time.Millisecond); err == nil {
		t.Fatal("waitForDNSValue(..., \"\", false) unexpectedly succeeded on SERVFAIL")
	}

	// Must PASS when TXT disappears and server returns NOERROR with empty answers (NODATA).
	mu.Lock()
	rcode = dns.RCodeNoError
	txts = nil
	mu.Unlock()
	if err := waitForDNSValue(t.Context(), udpAddr, fqdn, "", false, time.Second); err != nil {
		t.Fatalf("waitForDNSValue(..., \"\", false) should pass on NOERROR with 0 TXT records: %v", err)
	}

	// Must PASS when server returns NXDOMAIN.
	mu.Lock()
	rcode = dns.RCodeNXDomain
	txts = nil
	mu.Unlock()
	if err := waitForDNSValue(t.Context(), udpAddr, fqdn, "", false, time.Second); err != nil {
		t.Fatalf("waitForDNSValue(..., \"\", false) should pass on NXDOMAIN: %v", err)
	}

	// Specific-value absence check: fails while target value is present, passes once only sibling value remains.
	mu.Lock()
	rcode = dns.RCodeNoError
	txts = []string{`"val1"`, `"val2"`}
	mu.Unlock()
	if err := waitForDNSValue(t.Context(), udpAddr, fqdn, `"val1"`, false, 150*time.Millisecond); err == nil {
		t.Fatal("waitForDNSValue(..., \"val1\", false) unexpectedly succeeded while val1 was still present")
	}
	mu.Lock()
	txts = []string{`"val2"`}
	mu.Unlock()
	if err := waitForDNSValue(t.Context(), udpAddr, fqdn, `"val1"`, false, time.Second); err != nil {
		t.Fatalf("waitForDNSValue(..., \"val1\", false) should pass once val1 is removed: %v", err)
	}

	// Verify verifyIssuedCertificate fails if challenge TXT is still present under NOERROR.
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pebble-root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "api.acme.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"api.acme.example"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPath := filepath.Join(t.TempDir(), "fullchain.pem")
	if err := os.WriteFile(leafPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pebbleMgmt := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(rootPEM)
	}))
	defer pebbleMgmt.Close()
	pebbleCA := filepath.Join(t.TempDir(), "pebble-ca.crt")
	if err := os.WriteFile(pebbleCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pebbleMgmt.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	shortCtx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	if err := verifyIssuedCertificate(shortCtx, leafPath, pebbleMgmt.URL, pebbleCA, []string{"api.acme.example"}, fqdn, []string{udpAddr}); err == nil {
		t.Fatal("verifyIssuedCertificate unexpectedly passed while challenge TXT was still present")
	}
}
