package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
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

func TestGeneratePKIAndUtilities(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"cert", "-dir", dir}, &out); err != nil {
		t.Fatalf("cert: %v", err)
	}
	for _, f := range []string{"ca.crt", "server.crt", "server.key", "pebble.crt", "pebble.key", "pebble-config.json"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Size() == 0 {
			t.Fatalf("missing %s: err=%v", f, err)
		}
	}

	// pick-ips on /16 and /28 subnets.
	out.Reset()
	if err := runMain(t.Context(), []string{"pick-ips", "-subnet", "172.24.0.0/16"}, &out); err != nil {
		t.Fatalf("pick-ips /16: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "172.24.0.200 172.24.0.201" {
		t.Fatalf("pick-ips /16 = %q", got)
	}
	ip1, ip2, err := pickSubnetIPs("192.168.10.0/28")
	if err != nil || ip1 != "192.168.10.12" || ip2 != "192.168.10.13" {
		t.Fatalf("pickSubnetIPs /28 = (%q,%q,%v)", ip1, ip2, err)
	}
	if _, _, err := pickSubnetIPs("bad-cidr"); err == nil {
		t.Fatal("expected error for invalid cidr")
	}

	// Tamper & empty dir check.
	origFile := filepath.Join(t.TempDir(), "bkp.bin")
	if err := os.WriteFile(origFile, bytes.Repeat([]byte{0x55}, 128), 0o600); err != nil {
		t.Fatal(err)
	}
	bodyOut := filepath.Join(t.TempDir(), "body.bin")
	hdrOut := filepath.Join(t.TempDir(), "hdr.bin")
	schemaOut := filepath.Join(t.TempDir(), "schema.bin")
	if err := runMain(t.Context(), []string{"tamper", "-in", origFile, "-out-body", bodyOut, "-out-hdr", hdrOut, "-out-schema", schemaOut}, &out); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	b1, _ := os.ReadFile(bodyOut)
	b2, _ := os.ReadFile(hdrOut)
	b3, _ := os.ReadFile(schemaOut)
	if b1[len(b1)-1] == 0x55 || b2[21] == 0x55 || b2[10] != 0x55 || b3[10] == 0x55 {
		t.Fatal("tamper did not flip expected bits (body, CreatedAt AAD byte 21, schema byte 10)")
	}
	emptyDir := t.TempDir()
	if err := runMain(t.Context(), []string{"tamper", "-check-empty", emptyDir}, &out); err != nil {
		t.Fatalf("check-empty on empty dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(emptyDir, "x"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkEmptyDir(emptyDir); err == nil {
		t.Fatal("expected checkEmptyDir to fail on non-empty dir")
	}
	if err := checkEmptyDir(filepath.Join(t.TempDir(), "nonexistent")); err != nil {
		t.Fatalf("checkEmptyDir nonexistent: %v", err)
	}

	// Plaintext leak helper & equalDS.
	if err := assertNoPlaintextLeak([]byte("encrypted bytes"), []string{"SQLite format 3"}); err != nil {
		t.Fatal(err)
	}
	if err := assertNoPlaintextLeak([]byte("contains SQLite format 3"), []string{"SQLite format 3"}); err == nil {
		t.Fatal("expected plaintext leak error")
	}
	dsA := []dsRecord{{KeyTag: 123, Algorithm: 13, DigestType: 2, Digest: "aabb"}}
	dsB := []dsRecord{{KeyTag: 123, Algorithm: 13, DigestType: 2, Digest: "AABB"}}
	if !equalDS(dsA, dsB) {
		t.Fatal("equalDS should match case-insensitively")
	}
	if equalDS(dsA, nil) || equalDS(nil, nil) {
		t.Fatal("equalDS should reject empty slices")
	}

	// CLI usage errors.
	for _, args := range [][]string{
		nil, {"unknown"}, {"cert"}, {"provision"}, {"s3-download"}, {"tamper"},
		{"verify-restored"}, {"delete-zone"}, {"verify-zone-restored"},
		{"setup-selfacme-dns"}, {"verify-selfacme"}, {"check-metrics"}, {"pick-ips"}, {"check-cli"},
	} {
		if err := runMain(t.Context(), args, io.Discard); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}
}

func TestCheckCLISubcommand(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		kind    string
		content string
		wantOut string
	}{
		{"status", `{"server_id":"0000000000000001","ready":true}`, "0000000000000001"},
		{"create", `{"backup":{"path":"/data/backups/a.bak","size_bytes":512,"s3_uploaded":true,"s3_key":"prod/orig1/a.bak"}}`, "/data/backups/a.bak prod/orig1/a.bak"},
		{"list", `{"backups":[{"destination":"local","name":"a.bak","size_bytes":512},{"destination":"s3","name":"a.bak","size_bytes":512}]}`, "local+s3 present"},
		{"verify", `{"valid":true,"backup":{"zones":2,"rrsets":8,"accounts":3,"batches":4}}`, "verify passed"},
		{"restore-new", `{"mode":"new-group","new_group":{"new_server_id":2}}`, "0000000000000002"},
		{"restore-zone", `{"mode":"zone","zone_restore":{"zone":"nsec.backup.test","created":true,"rrsets_restored":4}}`, "nsec.backup.test"},
	}
	for _, tc := range cases {
		var out bytes.Buffer
		f := write(tc.kind+".json", tc.content)
		if err := runMain(t.Context(), []string{"check-cli", "-kind", tc.kind, "-file", f}, &out); err != nil {
			t.Fatalf("check-cli %s: %v", tc.kind, err)
		}
		if !strings.Contains(out.String(), tc.wantOut) {
			t.Fatalf("check-cli %s output = %q, want %q", tc.kind, out.String(), tc.wantOut)
		}
		bad := write(tc.kind+"-bad.json", `{"error":"boom"}`)
		if err := runMain(t.Context(), []string{"check-cli", "-kind", tc.kind, "-file", bad}, io.Discard); err == nil {
			t.Fatalf("check-cli %s should fail on error JSON", tc.kind)
		}
	}
	if err := runMain(t.Context(), []string{"check-cli", "-kind", "other", "-file", write("x.json", "{}")}, io.Discard); err == nil {
		t.Fatal("expected error for unknown check-cli kind")
	}
}

func TestS3DownloadAndBackupMetrics(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab, 0xcd}, 64)
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=ak1/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/udns-backups/prod/orig1/bkp.bak" {
			_, _ = w.Write(payload)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s3Srv.Close()

	outFile := filepath.Join(t.TempDir(), "dl.bak")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{
		"s3-download", "-endpoint", s3Srv.URL, "-bucket", "udns-backups",
		"-region", "us-east-1", "-access", "ak1", "-secret", "sk1",
		"-key", "prod/orig1/bkp.bak", "-out", outFile,
	}, &out); err != nil {
		t.Fatalf("s3-download: %v", err)
	}
	got, err := os.ReadFile(outFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded bytes mismatch: err=%v len=%d", err, len(got))
	}
	if _, err := s3DownloadIndependent(t.Context(), s3Srv.URL, "udns-backups", "us-east-1", "ak1", "sk1", "missing", nil); err == nil {
		t.Fatal("expected error for missing S3 key")
	}

	// Backup metrics check.
	metSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `# HELP udns_backup_last_success_timestamp_seconds
udns_backup_last_success_timestamp_seconds{destination="local"} 1.79e+09
udns_backup_last_success_timestamp_seconds{destination="s3"} 1.79e+09
udns_backup_last_size_bytes{destination="local"} 1234
udns_backup_last_size_bytes{destination="s3"} 1234
udns_backup_failures_total{destination="local"} 0
udns_backup_failures_total{destination="s3"} 0
`)
	}))
	defer metSrv.Close()
	if err := runMain(t.Context(), []string{"check-metrics", "-metrics", metSrv.URL}, &out); err != nil {
		t.Fatalf("check-metrics: %v", err)
	}
}

func startMockDNS(t *testing.T, handler func(q dns.Question) (dns.RCode, []dns.Record)) string {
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
			var outBuf [4096]byte
			var b dns.Builder
			if m.Header.Opcode == dns.OpcodeUpdate {
				b.Reset(outBuf[:], dns.Header{ID: m.Header.ID, Response: true, Opcode: dns.OpcodeUpdate, RCode: dns.RCodeNoError})
				_ = b.AddQuestion(m.Question)
			} else {
				rcode, rrs := handler(m.Question)
				b.Reset(outBuf[:], dns.Header{ID: m.Header.ID, Response: true, Authoritative: true, RCode: rcode})
				_ = b.AddQuestion(m.Question)
				for _, rr := range rrs {
					_ = b.AddRecord(dns.SectionAnswer, rr)
				}
			}
			wire, err := b.Finish()
			if err == nil {
				_, _ = pc.WriteTo(wire, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestProvisionRestoreDeleteAndSelfACMEMocks(t *testing.T) {
	var (
		mu          sync.Mutex
		nsecDeleted bool
		dnssecModes = map[string]string{"nsec3.backup.test": "nsec3", "nsec.backup.test": "nsec3"}
	)
	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "s1", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			_, _ = io.WriteString(w, `{"must_change_password":true}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password":
			_, _ = io.WriteString(w, `{"must_change_password":false}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			var body struct {
				Role string `json:"role"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"secret":"tok-%s"}`, body.Role)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/users":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/permissions/"):
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/rrsets/"):
			if r.Header.Get("Authorization") == "Bearer tok-viewer" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
			zone := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/zones/"), "/dnssec")
			mu.Lock()
			den := dnssecModes[zone]
			mu.Unlock()
			w.Header().Set("ETag", `"v1"`)
			tag := 11111
			if zone == "nsec.backup.test" {
				tag = 22222
			}
			_, _ = fmt.Fprintf(w, `{"state":"active","denial":%q,"keys":[{"key_tag":%d,"state":"active","dnskey":"257 3 13 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}],"ds":[{"key_tag":%d,"algorithm":13,"digest_type":2,"digest":"AABBCC"}]}`, den, tag, tag)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/enable"):
			_, _ = io.WriteString(w, `{"state":"active"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/set-denial"):
			zone := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/zones/"), "/dnssec/set-denial")
			mu.Lock()
			dnssecModes[zone] = "nsec"
			mu.Unlock()
			_, _ = io.WriteString(w, `{"state":"active","denial":"nsec"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tsig-keys"):
			w.WriteHeader(http.StatusCreated)
			sec := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
			_, _ = fmt.Fprintf(w, `{"tsig_key":{"key_name":"tsig-key.nsec3.backup.test"},"secret":%q}`, sec)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tsig-keys"):
			_, _ = io.WriteString(w, `{"items":[{"key_name":"tsig-key.nsec3.backup.test"}]}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/zones/"):
			w.Header().Set("ETag", `"v2"`)
			_, _ = io.WriteString(w, `{"name":"nsec.backup.test"}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/zones/nsec.backup.test":
			mu.Lock()
			nsecDeleted = true
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	caPath := filepath.Join(t.TempDir(), "api-ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: apiSrv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	rootName, _ := dns.ParseName(".")
	rrsigData, _ := dns.ParseData(dns.TypeRRSIG, "A 13 3 300 20270101000000 20260101000000 12345 nsec3.backup.test. AAAA", rootName)
	dnskeyData, _ := dns.ParseData(dns.TypeDNSKEY, "257 3 13 AAAA", rootName)

	dnsAddr := startMockDNS(t, func(q dns.Question) (dns.RCode, []dns.Record) {
		mu.Lock()
		del := nsecDeleted
		mu.Unlock()
		qn := q.Name.Lower().String()
		if del && strings.HasSuffix(qn, "nsec.backup.test.") {
			return dns.RCodeRefused, nil
		}
		mk := func(typ dns.Type, val string) []dns.Record {
			d, _ := dns.ParseData(typ, val, q.Name)
			return []dns.Record{
				{Name: q.Name, Type: typ, Class: dns.ClassIN, TTL: 300, Data: d},
				{Name: q.Name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, Data: rrsigData},
			}
		}
		switch qn + "/" + q.Type.String() {
		case "www.nsec3.backup.test./A":
			d1, _ := dns.ParseData(dns.TypeA, "192.0.2.10", q.Name)
			d2, _ := dns.ParseData(dns.TypeA, "192.0.2.11", q.Name)
			return dns.RCodeNoError, []dns.Record{
				{Name: q.Name, Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, Data: d1},
				{Name: q.Name, Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, Data: d2},
				{Name: q.Name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, Data: rrsigData},
			}
		case "txt.nsec3.backup.test./TXT":
			return dns.RCodeNoError, mk(dns.TypeTXT, `"backup-e2e-nsec3-record"`)
		case "app.nsec.backup.test./A":
			return dns.RCodeNoError, mk(dns.TypeA, "198.51.100.20")
		case "info.nsec.backup.test./TXT":
			return dns.RCodeNoError, mk(dns.TypeTXT, `"backup-e2e-nsec-record"`)
		case "postrestore.nsec3.backup.test./A":
			return dns.RCodeNoError, mk(dns.TypeA, "192.0.2.77")
		case "tsig-restored.nsec3.backup.test./A":
			return dns.RCodeNoError, mk(dns.TypeA, "192.0.2.88")
		case "http01.selfacme.test./A":
			return dns.RCodeNoError, mk(dns.TypeA, "172.20.0.200")
		case "alpn01.selfacme.test./A":
			return dns.RCodeNoError, mk(dns.TypeA, "172.20.0.201")
		case "nsec3.backup.test./DNSKEY", "nsec.backup.test./DNSKEY":
			return dns.RCodeNoError, []dns.Record{
				{Name: q.Name, Type: dns.TypeDNSKEY, Class: dns.ClassIN, TTL: 300, Data: dnskeyData},
				{Name: q.Name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, Data: rrsigData},
			}
		default:
			return dns.RCodeNXDomain, nil
		}
	})

	statePath := filepath.Join(t.TempDir(), "state.json")
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{
		"provision", "-api", apiSrv.URL, "-dns", dnsAddr, "-ca", caPath,
		"-user", "admin", "-pass", "InitPass123456", "-server-id", "0000000000000001", "-out", statePath,
	}, &out); err != nil {
		t.Fatalf("provision: %v", err)
	}

	if err := runMain(t.Context(), []string{
		"verify-restored", "-api", apiSrv.URL, "-dns", dnsAddr,
		"-peer-api", apiSrv.URL, "-peer-dns", dnsAddr,
		"-ca", caPath, "-state", statePath, "-new-server-id", "0000000000000002",
	}, &out); err != nil {
		t.Fatalf("verify-restored: %v", err)
	}
	// Must fail when ServerID did not change.
	if err := runMain(t.Context(), []string{
		"verify-restored", "-api", apiSrv.URL, "-dns", dnsAddr,
		"-peer-api", apiSrv.URL, "-peer-dns", dnsAddr,
		"-ca", caPath, "-state", statePath, "-new-server-id", "0000000000000001",
	}, io.Discard); err == nil {
		t.Fatal("verify-restored should fail when ServerID is unchanged")
	}

	if err := runMain(t.Context(), []string{
		"delete-zone", "-api", apiSrv.URL, "-ca", caPath, "-state", statePath,
		"-zone", "nsec.backup.test", "-dns", dnsAddr,
	}, &out); err != nil {
		t.Fatalf("delete-zone: %v", err)
	}

	mu.Lock()
	nsecDeleted = false
	mu.Unlock()
	if err := runMain(t.Context(), []string{
		"verify-zone-restored", "-dns", dnsAddr, "-state", statePath, "-zone", "nsec.backup.test",
	}, &out); err != nil {
		t.Fatalf("verify-zone-restored: %v", err)
	}

	if err := runMain(t.Context(), []string{
		"setup-selfacme-dns", "-api", apiSrv.URL, "-dns", dnsAddr, "-ca", caPath,
		"-state", statePath, "-http01-ip", "172.20.0.200", "-alpn01-ip", "172.20.0.201",
	}, &out); err != nil {
		t.Fatalf("setup-selfacme-dns: %v", err)
	}

	// Mock Pebble root CA + self-ACME HTTPS server + metrics server.
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pebble-root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "http01.selfacme.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"http01.selfacme.test"},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	tlsCert := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}

	acmeHTTPS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"openapi":"3.1.0"}`)
	}))
	acmeHTTPS.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{tlsCert}}
	acmeHTTPS.StartTLS()
	defer acmeHTTPS.Close()

	pebbleMgmt := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(rootPEM)
	}))
	defer pebbleMgmt.Close()
	pebbleCA := filepath.Join(t.TempDir(), "pebble-ca.crt")
	_ = os.WriteFile(pebbleCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pebbleMgmt.Certificate().Raw}), 0o600)

	certMetrics := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "udns_tls_cert_not_after_timestamp_seconds %d\nudns_tls_cert_renewal_failing 0\n", time.Now().Add(24*time.Hour).Unix())
	}))
	defer certMetrics.Close()

	if err := runMain(t.Context(), []string{
		"verify-selfacme", "-label", "http-01", "-https", acmeHTTPS.Listener.Addr().String(),
		"-server-name", "http01.selfacme.test", "-metrics", certMetrics.URL,
		"-pebble-mgmt", pebbleMgmt.URL, "-ca", pebbleCA, "-timeout", "5s",
	}, &out); err != nil {
		t.Fatalf("verify-selfacme: %v", err)
	}
}
