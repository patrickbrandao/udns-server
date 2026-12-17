package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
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
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestRetentionPeriodsAndCLI(t *testing.T) {
	// Mock S3 server supporting PutObject, ListObjectsV2, and DeleteObject.
	var (
		mu   sync.Mutex
		objs = map[string][]byte{}
	)
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/ret-bucket/")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objs[key] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			delete(objs, key)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				var sb strings.Builder
				sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>`)
				for k, v := range objs {
					fmt.Fprintf(&sb, `<Contents><Key>%s</Key><LastModified>%s</LastModified><Size>%d</Size><ETag>"1"</ETag></Contents>`,
						k, time.Now().UTC().Format(time.RFC3339), len(v))
				}
				sb.WriteString(`</ListBucketResult>`)
				_, _ = io.WriteString(w, sb.String())
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer s3Srv.Close()

	var out bytes.Buffer
	if err := runMain(t.Context(), []string{
		"periods", "-dir", t.TempDir(),
		"-s3-endpoint", s3Srv.URL, "-s3-bucket", "ret-bucket", "-s3-prefix", "ret",
		"-s3-region", "us-east-1", "-s3-access", "ak1", "-s3-secret", "sk1",
	}, &out); err != nil {
		t.Fatalf("periods: %v", err)
	}
	if !strings.Contains(out.String(), "all specs/004 periods verified") {
		t.Fatalf("unexpected periods output: %s", out.String())
	}

	// PKI + mkfifo + CLI usage errors.
	pkiDir := filepath.Join(t.TempDir(), "pki")
	if err := runMain(t.Context(), []string{"cert", "-dir", pkiDir}, &out); err != nil {
		t.Fatalf("cert: %v", err)
	}
	fifoPath := filepath.Join(t.TempDir(), "logs", "query.log")
	if err := runMain(t.Context(), []string{"mkfifo", "-path", fifoPath}, &out); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	for _, args := range [][]string{
		nil, {"unknown"}, {"cert"}, {"periods"}, {"set-switch-deadline"},
		{"check-switch"}, {"flood-stuck"}, {"verify-security"},
		{"leak-exercise"}, {"leak-scan"}, {"mkfifo"},
	} {
		if err := runMain(t.Context(), args, io.Discard); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}
}

func startMockUDP(t *testing.T) string {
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
			var ob [512]byte
			var b dns.Builder
			b.Reset(ob[:], dns.Header{ID: m.Header.ID, Response: true, Opcode: m.Header.Opcode, RCode: dns.RCodeNoError})
			_ = b.AddQuestion(m.Question)
			if wire, err := b.Finish(); err == nil {
				_, _ = pc.WriteTo(wire, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestSwitchStuckAndLeakHelpers(t *testing.T) {
	// 1. Test setSwitchDeadline on a real store DB.
	dir := t.TempDir()
	st, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	u := time.Now().UTC().Add(time.Hour)
	if _, err := st.SetSwitch(t.Context(), store.SwitchQueryLog, 0, true, &u); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runMain(t.Context(), []string{"set-switch-deadline", "-data-dir", dir, "-in", "2s"}, &out); err != nil {
		t.Fatalf("set-switch-deadline: %v", err)
	}

	// 2. Test stuck-syslog server accepts and exits on cancel.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- runStuckTCPServer(ctx, "127.0.0.1:0")
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runStuckTCPServer: %v", err)
	}

	// 3. Mock API + DNS + metrics for check-switch, flood-stuck, verify-security, leak-exercise, leak-scan.
	tsigSec := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/session":
			var body struct {
				Password string `json:"password"`
			}
			_ = bytes.NewReader(nil)
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), "WrongPassword") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = body
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "cookie-canary-secret-12345", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			_, _ = io.WriteString(w, `{"must_change_password":true}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password":
			_, _ = io.WriteString(w, `{"must_change_password":false}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/status":
			_, _ = io.WriteString(w, `{"query_log":{"enabled":true},"debug":{"enabled":true}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/zones":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/zones":
			_, _ = io.WriteString(w, `{"items":[]}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dnssec"):
			w.Header().Set("ETag", `"v1"`)
			_, _ = io.WriteString(w, `{"state":"off"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dnssec/enable"):
			_, _ = io.WriteString(w, `{"state":"enabling"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/users":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"secret":"udns_LeakCanaryTokenSecret999"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tsig-keys"):
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"tsig_key":{"key_name":"leak-tsig.leak.ret.test"},"secret":%q}`, tsigSec)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()
	caPath := filepath.Join(t.TempDir(), "ca.crt")
	_ = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: apiSrv.Certificate().Raw}), 0o600)

	dnsAddr := startMockUDP(t)
	metSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `udns_log_queue_dropped_total{queue="general"} 12
udns_log_queue_dropped_total{queue="security"} 0
udns_log_destination_dropped_total{destination="file"} 50
udns_log_destination_dropped_total{destination="syslog-remote"} 5
`)
	}))
	defer metSrv.Close()

	if err := runMain(t.Context(), []string{
		"check-switch", "-api", apiSrv.URL, "-dns", dnsAddr, "-ca", caPath,
		"-user", "admin", "-pass", "TestPass123456", "-want-enabled=true", "-probe", "p.ret.test.",
	}, &out); err != nil {
		t.Fatalf("check-switch: %v", err)
	}

	if err := runMain(t.Context(), []string{
		"flood-stuck", "-api", apiSrv.URL, "-dns", dnsAddr, "-metrics", metSrv.URL, "-ca", caPath, "-queries", "160",
	}, &out); err != nil {
		t.Fatalf("flood-stuck: %v", err)
	}

	// verify-security pass & fail cases.
	secLog := filepath.Join(t.TempDir(), "sec.log")
	var secSB strings.Builder
	for range 20 {
		secSB.WriteString(`{"type":"security","msg":"sign in refused","unknown_user":true}` + "\n")
	}
	_ = os.WriteFile(secLog, []byte(secSB.String()), 0o600)
	if err := runMain(t.Context(), []string{"verify-security", "-log", secLog, "-count", "20"}, &out); err != nil {
		t.Fatalf("verify-security: %v", err)
	}
	if err := verifySecurityCanaries(secLog, 25, io.Discard); err == nil {
		t.Fatal("expected verifySecurityCanaries to fail when canaries are missing")
	}

	// leak-exercise + leak-scan pass & leak detection failure.
	canariesFile := filepath.Join(t.TempDir(), "canaries.json")
	bkpKeyHex := hex.EncodeToString(bytes.Repeat([]byte{0x77}, 32))
	if err := runMain(t.Context(), []string{
		"leak-exercise", "-api", apiSrv.URL, "-dns", dnsAddr, "-ca", caPath,
		"-user", "admin", "-pass", "LeakCanary-Init-123456!",
		"-group-secret", "LeakCanary-GroupSecret-ABC",
		"-backup-key", bkpKeyHex,
		"-s3-secret", "LeakCanary-S3Secret-XYZ",
		"-out", canariesFile,
	}, &out); err != nil {
		t.Fatalf("leak-exercise: %v", err)
	}

	logDir := t.TempDir()
	f1 := filepath.Join(logDir, "service.log")
	f2 := filepath.Join(logDir, "query.log")
	f3 := filepath.Join(logDir, "debug.log")
	_ = os.WriteFile(f1, []byte(`{"type":"service","msg":"started"}`+"\n"), 0o600)
	_ = os.WriteFile(f2, []byte(`{"type":"query","name":"leak.ret.test."}`+"\n"), 0o600)
	_ = os.WriteFile(f3, []byte(`{"type":"debug","msg":"api","authorization":"[redacted]"}`+"\n"), 0o600)
	mkPath := filepath.Join(dir, "master.key")
	if err := runMain(t.Context(), []string{
		"leak-scan", "-canaries", canariesFile,
		"-logs", strings.Join([]string{f1, f2, f3}, ","),
		"-master-key", mkPath, "-data-dir", dir,
	}, &out); err != nil {
		t.Fatalf("leak-scan clean: %v", err)
	}

	// Planting a secret in debug.log MUST fail leak-scan.
	_ = os.WriteFile(f3, []byte(`{"type":"debug","token":"udns_LeakCanaryTokenSecret999"}`+"\n"), 0o600)
	if err := runMain(t.Context(), []string{
		"leak-scan", "-canaries", canariesFile,
		"-logs", strings.Join([]string{f1, f2, f3}, ","),
	}, io.Discard); err == nil {
		t.Fatal("leak-scan must fail when a secret token appears in debug.log")
	}
}
