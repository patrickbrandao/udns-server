package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func makeCLITestBundle(t *testing.T, sans []string, ver uint64) (map[string]any, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          new(big.Int).SetUint64(100 + ver),
		Subject:               pkix.Name{CommonName: sans[0]},
		DNSNames:              sans,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	chainPEM := []byte{}
	fullchainPEM := certPEM

	hashes := cert.ComputeZoneCertHashes(privPEM, pubPEM, certPEM, chainPEM, fullchainPEM)
	sums := cert.FormatSHA256SUMS(hashes)
	etag := cert.FormatETag(hashes.BundleSHA256)
	na := tmpl.NotAfter
	return map[string]any{
		"zone":          "example.com",
		"cert_id":       "default",
		"cert_version":  ver,
		"key_algorithm": "ecdsa-p256",
		"not_after":     na,
		"private_key":   string(privPEM),
		"public_key":    string(pubPEM),
		"certificate":   string(certPEM),
		"intermediate":  string(chainPEM),
		"fullchain":     string(fullchainPEM),
		"sha256sums":    sums,
		"hashes":        hashes,
		"etag":          etag,
	}, etag
}

func TestCertPullAtomicSHA256ETag304AndReload(t *testing.T) {
	bundle, etag := makeCLITestBundle(t, []string{"example.com", "*.example.com"}, 1)
	var hits atomic.Int32
	var corruptHash atomic.Bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer tok-secret-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/v1/zones/example.com/certificate/bundle" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("If-None-Match") == etag {
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", etag)
		payload := make(map[string]any, len(bundle))
		for k, v := range bundle {
			payload[k] = v
		}
		if corruptHash.Load() {
			payload["hashes"] = store.ZoneCertHashes{BundleSHA256: strings.Repeat("0", 64)}
		}
		raw, merr := json.Marshal(payload)
		if merr != nil {
			http.Error(w, merr.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	// Write server CA to --ca-file.
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("tok-secret-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(t.TempDir(), "certs")
	reloadMarker := filepath.Join(t.TempDir(), "reloaded")
	reloadCmd := "echo reloaded >> " + reloadMarker

	// 1. Corrupt hash must fail BEFORE writing files or running reload-cmd!
	corruptHash.Store(true)
	var outBuf, errBuf bytes.Buffer
	sys := newSystem(&outBuf, &errBuf)
	code := runCertPull(sys, []string{
		"--url", srv.URL, "--token-file", tokFile, "--zone", "example.com",
		"--out", outDir, "--ca-file", caFile, "--reload-cmd", reloadCmd,
	})
	if code != exitFailure {
		t.Fatalf("corrupt hash exit = %d, want %d (stderr=%s)", code, exitFailure, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(outDir, "privkey.pem")); !os.IsNotExist(err) {
		t.Fatalf("privkey.pem must not be written on hash mismatch")
	}
	if _, err := os.Stat(reloadMarker); !os.IsNotExist(err) {
		t.Fatalf("reload-cmd must not run on hash mismatch")
	}

	// 2. Valid pull writes all 6 files + .udns-etag with 0600 on privkey.pem, 0644 on public files, and runs reload-cmd!
	corruptHash.Store(false)
	outBuf.Reset()
	errBuf.Reset()
	code = runCertPull(sys, []string{
		"--url", srv.URL, "--token-file", tokFile, "--zone", "example.com",
		"--out", outDir, "--ca-file", caFile, "--reload-cmd", reloadCmd, "--json",
	})
	if code != exitOK {
		t.Fatalf("valid pull exit = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	var res certPullResult
	if err := json.Unmarshal(outBuf.Bytes(), &res); err != nil {
		t.Fatalf("decode JSON: %v (%s)", err, outBuf.String())
	}
	if res.Status != "updated" || !res.ReloadRan || res.Version != 1 {
		t.Fatalf("unexpected pull result: %+v", res)
	}
	stPriv, err := os.Stat(filepath.Join(outDir, "privkey.pem"))
	if err != nil || stPriv.Mode().Perm() != 0o600 {
		t.Fatalf("privkey.pem mode = %v (err=%v), want 0600", stPriv, err)
	}
	for _, fn := range []string{"pubkey.pem", "cert.pem", "chain.pem", "fullchain.pem", "SHA256SUMS", ".udns-etag"} {
		st, serr := os.Stat(filepath.Join(outDir, fn))
		if serr != nil || st.Mode().Perm() != 0o644 {
			t.Fatalf("%s mode = %v (err=%v), want 0644", fn, st, serr)
		}
	}
	markBytes, err := os.ReadFile(reloadMarker)
	if err != nil || strings.Count(string(markBytes), "reloaded") != 1 {
		t.Fatalf("expected reload-cmd to run once, got %q (err=%v)", string(markBytes), err)
	}

	// 3. Second pull sends If-None-Match -> 304 Not Modified, exits 0, does NOT re-run reload-cmd!
	outBuf.Reset()
	errBuf.Reset()
	code = runCertPull(sys, []string{
		"--url", srv.URL, "--token-file", tokFile, "--zone", "example.com",
		"--out", outDir, "--ca-file", caFile, "--reload-cmd", reloadCmd, "--json",
	})
	if code != exitOK {
		t.Fatalf("304 pull exit = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	res = certPullResult{}
	if err := json.Unmarshal(outBuf.Bytes(), &res); err != nil {
		t.Fatalf("decode 304 JSON: %v", err)
	}
	if res.Status != "not_modified" || res.ReloadRan {
		t.Fatalf("expected not_modified without reload, got %+v", res)
	}
	markBytes, _ = os.ReadFile(reloadMarker)
	if strings.Count(string(markBytes), "reloaded") != 1 {
		t.Fatalf("reload-cmd must NOT run on 304, marker=%q", string(markBytes))
	}
}

func TestCertStatusOfflineAndCompletionIncludesCert(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "config.yaml")
	cfgYAML := "data_dir: " + dir + "\n"
	if err := os.WriteFile(cfgFile, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Completion scripts include cert pull/status/renew.
	for _, sh := range []string{"bash", "zsh"} {
		var out, errBuf bytes.Buffer
		code := runCompletion(newSystem(&out, &errBuf), []string{sh})
		if code != exitOK {
			t.Fatalf("completion %s failed: %d %s", sh, code, errBuf.String())
		}
		if !strings.Contains(out.String(), "cert") || !strings.Contains(out.String(), "pull") {
			t.Fatalf("completion %s missing cert pull subcommand", sh)
		}
	}

	// cert status offline reports missing zone cleanly.
	var out, errBuf bytes.Buffer
	code := runCertStatus(newSystem(&out, &errBuf), []string{"--config", cfgFile, "--zone", "missing.example"})
	if code != exitFailure || !strings.Contains(errBuf.String(), "not found") {
		t.Fatalf("cert status missing zone: code=%d stderr=%q", code, errBuf.String())
	}

	// Usage validation checks (exit code 2).
	for _, tc := range []struct {
		fn   func(*system, []string) int
		args []string
	}{
		{runCertStatus, []string{}},
		{runCertRenew, []string{}},
		{runCertRenew, []string{"--zone", "example.com", "--timeout", "0s"}},
		{runCertPull, []string{}},
		{runCertPull, []string{"--url", "ftp://bad", "--token", "t", "--zone", "example.com", "--out", dir}},
		{runCertPull, []string{"--url", "https://example.com", "--zone", "example.com", "--out", dir}},
		{runCertPull, []string{"--url", "https://example.com", "--token", "t", "--out", dir}},
		{runCertPull, []string{"--url", "https://example.com", "--token", "t", "--zone", "example.com"}},
		{runCertPull, []string{"--url", "https://example.com", "--token", "t", "--zone", "example.com", "--out", dir, "--once=false", "--watch=false"}},
	} {
		out.Reset()
		errBuf.Reset()
		if got := tc.fn(newSystem(&out, &errBuf), tc.args); got != exitUsage {
			t.Fatalf("args %v: got exit %d, want %d (stderr=%s)", tc.args, got, exitUsage, errBuf.String())
		}
	}

	// Verify per-record URL builder.
	if got := buildBundleURL("https://dns.example.com/", "example.com", "mail.example.com"); got != "https://dns.example.com/api/v1/zones/example.com/certificates/mail.example.com/bundle" {
		t.Fatalf("buildBundleURL record = %q", got)
	}
	if got := buildBundleURL("https://dns.example.com/api/v1", "example.com", "default"); got != "https://dns.example.com/api/v1/zones/example.com/certificate/bundle" {
		t.Fatalf("buildBundleURL default = %q", got)
	}
}

func TestCertLocalSocketStatusAndZoneCertGauges(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	// Seed example.com zone directly via store, then close so offline cert status can open it.
	if err := seedZoneForTest(t, db, "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte("data_dir: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Test cert status offline on existing zone (default disabled).
	var out, errBuf bytes.Buffer
	code := runCertStatus(newSystem(&out, &errBuf), []string{"--config", cfgFile, "--zone", "example.com", "--json"})
	if code != exitOK {
		t.Fatalf("cert status offline existing zone: code=%d stderr=%s", code, errBuf.String())
	}
	var stRes certLocalStatusResult
	if err := json.Unmarshal(out.Bytes(), &stRes); err != nil {
		t.Fatalf("decode cert status JSON: %v", err)
	}
	if stRes.Zone != "example.com" || stRes.CertID != "default" || stRes.Status != "disabled" {
		t.Fatalf("unexpected cert status: %+v", stRes)
	}

	// Verify human output formatting.
	out.Reset()
	errBuf.Reset()
	code = runCertStatus(newSystem(&out, &errBuf), []string{"--config", cfgFile, "--zone", "example.com"})
	if code != exitOK || !strings.Contains(out.String(), "example.com") || !strings.Contains(out.String(), "disabled") {
		t.Fatalf("cert status human: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	// Reopen DB and verify startZoneCertificates and zoneCertGauges wiring on server struct.
	db2, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db2.Close() }()
	cfg, _, err := newSystem(&out, &errBuf).loadConfig(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{sys: newSystem(&out, &errBuf), cfg: cfg, db: db2}
	if err := srv.startZoneCertificates(t.Context()); err != nil {
		t.Fatalf("startZoneCertificates: %v", err)
	}
	if srv.zoneCertService == nil || srv.zoneCertCoord == nil || srv.zoneCertMetrics == nil {
		t.Fatalf("expected zoneCertService, zoneCertCoord, zoneCertMetrics initialized")
	}
	gauges := srv.zoneCertGauges()
	if gauges.ByStatus == nil {
		t.Fatalf("expected non-nil ByStatus map")
	}
}

func seedZoneForTest(t *testing.T, db *store.Store, name string) error {
	t.Helper()
	z, err := dns.ParseName(name)
	if err != nil {
		return err
	}
	z = z.Lower()
	soa, err := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.example.net. hostmaster.example.net. 1 7200 3600 1209600 300"}, z)
	if err != nil {
		return err
	}
	ns, err := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1.example.net."}, z)
	if err != nil {
		return err
	}
	_, err = db.Commit(t.Context(), store.Edit{
		Author: "test",
		Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(z), Value: store.Value{Data: []byte(`{}`)}},
			{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: &ns}},
		},
	})
	return err
}

func TestCertPullHTTPWarningAndRedirectHardening(t *testing.T) {
	// 1. Non-loopback http:// emits a clear warning to stderr; loopback does not.
	if !isLoopbackHost("127.0.0.1") || !isLoopbackHost("::1") || !isLoopbackHost("localhost") {
		t.Fatalf("expected loopback hosts to be recognized")
	}
	if isLoopbackHost("dns.example.com") || isLoopbackHost("192.0.2.10") {
		t.Fatalf("non-loopback hosts must not be treated as loopback")
	}

	var outBuf, errBuf bytes.Buffer
	sys := newSystem(&outBuf, &errBuf)
	// Port 99999 fails immediately in net.Dial without network I/O, after emitting the warning.
	code := runCertPull(sys, []string{
		"--url", "http://example.invalid:99999", "--token", "tok", "--zone", "example.com", "--out", t.TempDir(),
	})
	if code != exitFailure {
		t.Fatalf("expected failure connecting to example.invalid:99999, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "warning: using unencrypted http://") {
		t.Fatalf("expected plaintext http warning on non-loopback host, got stderr=%q", errBuf.String())
	}

	// 2. CheckRedirect refuses https -> http downgrade and strips Authorization on cross-origin redirect.
	client, err := buildCertPullHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	if client.CheckRedirect == nil {
		t.Fatal("expected non-nil CheckRedirect")
	}

	ctx := t.Context()
	httpsOrig, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://dns.example.com/api/v1/zones/example.com/certificate/bundle", http.NoBody)
	httpsOrig.Header.Set("Authorization", "Bearer secret-tok")

	httpDowngrade, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://dns.example.com/redirected", http.NoBody)
	httpDowngrade.Header.Set("Authorization", "Bearer secret-tok")
	if err := client.CheckRedirect(httpDowngrade, []*http.Request{httpsOrig}); err == nil {
		t.Fatalf("expected error on https -> http redirect downgrade")
	}

	crossOrigin, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://other.example.net/bundle", http.NoBody)
	crossOrigin.Header.Set("Authorization", "Bearer secret-tok")
	if err := client.CheckRedirect(crossOrigin, []*http.Request{httpsOrig}); err != nil {
		t.Fatalf("cross-origin https redirect should strip Authorization without error, got %v", err)
	}
	if got := crossOrigin.Header.Get("Authorization"); got != "" {
		t.Fatalf("Authorization header leaked across origin redirect: %q", got)
	}

	sameOrig, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://dns.example.com:443/v2/bundle", http.NoBody)
	sameOrig.Header.Set("Authorization", "Bearer secret-tok")
	if err := client.CheckRedirect(sameOrig, []*http.Request{httpsOrig}); err != nil {
		t.Fatalf("same-origin https redirect failed: %v", err)
	}
	if got := sameOrig.Header.Get("Authorization"); got != "Bearer secret-tok" {
		t.Fatalf("same-origin redirect unexpectedly stripped Authorization: %q", got)
	}
}

func TestCertPullReloadFailureRetriesWithoutCachingETag(t *testing.T) {
	bundle, etag := makeCLITestBundle(t, []string{"example.com", "*.example.com"}, 1)
	var hits atomic.Int32
	var notModHits atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == etag {
			notModHits.Add(1)
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", etag)
		raw, err := json.Marshal(bundle)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "certs")
	flagFile := filepath.Join(t.TempDir(), "allow-reload")
	reloadCount := filepath.Join(t.TempDir(), "reload-count")
	// Fails until flagFile exists, then succeeds and appends a line to reloadCount.
	reloadCmd := "test -f " + flagFile + " && echo ok >> " + reloadCount

	var outBuf, errBuf bytes.Buffer
	sys := newSystem(&outBuf, &errBuf)

	// 1. First pull: reload fails -> exitFailure, cert files exist, .udns-etag MUST NOT exist!
	code := runCertPull(sys, []string{
		"--url", srv.URL, "--token", "tok", "--zone", "example.com",
		"--out", outDir, "--ca-file", caFile, "--reload-cmd", reloadCmd,
	})
	if code != exitFailure {
		t.Fatalf("first pull with failing reload: exit = %d, want %d", code, exitFailure)
	}
	if _, err := os.Stat(filepath.Join(outDir, "privkey.pem")); err != nil {
		t.Fatalf("expected privkey.pem written before reload: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, certETagFilename)); !os.IsNotExist(err) {
		t.Fatalf(".udns-etag must NOT be written when --reload-cmd fails (err=%v)", err)
	}

	// 2. Make reload succeed and run second pull -> MUST NOT get 304, MUST run reload, and MUST write .udns-etag!
	if err := os.WriteFile(flagFile, []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outBuf.Reset()
	errBuf.Reset()
	code = runCertPull(sys, []string{
		"--url", srv.URL, "--token", "tok", "--zone", "example.com",
		"--out", outDir, "--ca-file", caFile, "--reload-cmd", reloadCmd, "--json",
	})
	if code != exitOK {
		t.Fatalf("second pull retry after reload fix: exit = %d, stderr=%s", code, errBuf.String())
	}
	var res2 certPullResult
	if err := json.Unmarshal(outBuf.Bytes(), &res2); err != nil {
		t.Fatalf("decode second pull JSON: %v", err)
	}
	if res2.Status != "updated" || !res2.ReloadRan {
		t.Fatalf("second pull must be updated with reload_ran=true, got %+v", res2)
	}
	if notModHits.Load() != 0 {
		t.Fatalf("second pull must not receive 304 before reload succeeds, got %d 304s", notModHits.Load())
	}
	if _, err := os.Stat(filepath.Join(outDir, certETagFilename)); err != nil {
		t.Fatalf(".udns-etag must exist after reload succeeds: %v", err)
	}
	if b, err := os.ReadFile(reloadCount); err != nil || strings.Count(string(b), "ok") != 1 {
		t.Fatalf("expected reload to succeed once, got %q (err=%v)", string(b), err)
	}

	// 3. Third pull now sends If-None-Match -> 304 Not Modified without re-running reload!
	outBuf.Reset()
	errBuf.Reset()
	code = runCertPull(sys, []string{
		"--url", srv.URL, "--token", "tok", "--zone", "example.com",
		"--out", outDir, "--ca-file", caFile, "--reload-cmd", reloadCmd, "--json",
	})
	if code != exitOK {
		t.Fatalf("third pull exit = %d, stderr=%s", code, errBuf.String())
	}
	var res3 certPullResult
	if err := json.Unmarshal(outBuf.Bytes(), &res3); err != nil {
		t.Fatalf("decode third pull JSON: %v", err)
	}
	if res3.Status != "not_modified" || res3.ReloadRan || notModHits.Load() != 1 {
		t.Fatalf("third pull must be 304 not_modified without reload, got %+v (304 hits=%d)", res3, notModHits.Load())
	}
}

func TestCertPullTokenFileValidation(t *testing.T) {
	dir := t.TempDir()

	// 1. Directory (non-regular file) is rejected.
	var errBuf bytes.Buffer
	if _, err := readCertPullTokenFile(dir, &errBuf); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("directory token-file = %v, want regular file error", err)
	}

	// 2. Oversized file (> 4 KiB) is rejected.
	bigFile := filepath.Join(dir, "big.tok")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte("a"), maxTokenFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCertPullTokenFile(bigFile, &errBuf); err == nil || !strings.Contains(err.Error(), "maximum size") {
		t.Fatalf("oversized token-file = %v, want maximum size error", err)
	}

	// 3. Permissive mode (0644) warns on stderr but returns trimmed token.
	looseFile := filepath.Join(dir, "loose.tok")
	if err := os.WriteFile(looseFile, []byte("  udns_tok_value \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	tok, err := readCertPullTokenFile(looseFile, &errBuf)
	if err != nil || tok != "udns_tok_value" {
		t.Fatalf("loose token-file = (%q, %v), want (udns_tok_value, nil)", tok, err)
	}
	if !strings.Contains(errBuf.String(), "warning: --token-file") || !strings.Contains(errBuf.String(), "0600") {
		t.Fatalf("expected permissive mode warning on stderr, got %q", errBuf.String())
	}

	// 4. Strict 0600 mode emits no warning.
	strictFile := filepath.Join(dir, "strict.tok")
	if err := os.WriteFile(strictFile, []byte("udns_strict\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	tok, err = readCertPullTokenFile(strictFile, &errBuf)
	if err != nil || tok != "udns_strict" || errBuf.Len() != 0 {
		t.Fatalf("strict token-file = (%q, %v, stderr=%q), want no warning", tok, err, errBuf.String())
	}
}
