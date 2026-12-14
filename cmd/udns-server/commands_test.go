package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
)

func decodeCheck(t *testing.T, out string) configCheckResult {
	t.Helper()
	var res configCheckResult
	dec := json.NewDecoder(strings.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&res); err != nil {
		t.Fatalf("invalid JSON %q: %v", out, err)
	}
	return res
}

func entry(t *testing.T, res configCheckResult, key string) config.Entry {
	t.Helper()
	for _, e := range res.Keys {
		if e.Key == key {
			return e
		}
	}
	t.Fatalf("key %s missing from %+v", key, res.Keys)
	return config.Entry{}
}

// Secret values used by the tests; none of them may appear in any output.
const (
	fixtureGroup  = "group-secret-value-0123456789abcdef-XYZ"
	fixtureAdmin  = "operator-pass-value-QWERTY"
	fixtureBackup = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	fixtureS3     = "s3-secret-key-value-ASDFGH"
)

func secretVars(t *testing.T) map[string]string {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "s3.secret")
	if err := os.WriteFile(keyFile, []byte(fixtureS3+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"UDNS_SYNC_GROUP_SECRET":         fixtureGroup,
		"UDNS_SYNC_NEW_GROUP":            "true",
		"UDNS_ADMIN_USERNAME":            "alice",
		"UDNS_ADMIN_PASSWORD":            fixtureAdmin,
		"UDNS_BACKUP_KEY":                fixtureBackup,
		"UDNS_BACKUP_S3_ENDPOINT":        "https://s3.example.net",
		"UDNS_BACKUP_S3_BUCKET":          "backups",
		"UDNS_BACKUP_S3_ACCESS_KEY":      "access-key-id-value",
		"UDNS_BACKUP_S3_SECRET_KEY_FILE": keyFile,
	}
}

func assertNoSecrets(t *testing.T, outputs ...string) {
	t.Helper()
	for _, out := range outputs {
		for _, s := range []string{fixtureGroup, fixtureAdmin, fixtureBackup, fixtureS3, "access-key-id-value"} {
			if strings.Contains(out, s) {
				t.Errorf("output shows the secret %q:\n%s", s, out)
			}
		}
	}
}

func TestConfigCheckText(t *testing.T) {
	e := newTestEnv(t, secretVars(t))
	if code := e.run("config", "check"); code != exitOK {
		t.Fatalf("exit code %d, stderr %q", code, e.stderr.String())
	}
	out := e.stdout.String()
	for _, want := range []string{
		"Configuration file: none (defaults and environment variables only)\nDefaults: host installation\n",
		"KEY ", "VALUE ", "SOURCE\n",
		"server.name ", "ns1.test ", "default\n",
		"sync.group_secret ", "[redacted]", "env UDNS_SYNC_GROUP_SECRET\n",
		"dns.rate_limit_exempt ", `""`,
		"\nThe configuration is valid.\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
	if e.stderr.String() != "" {
		t.Errorf("stderr: %q", e.stderr.String())
	}
	assertNoSecrets(t, out, e.stderr.String())
}

func TestConfigCheckJSON(t *testing.T) {
	e := newTestEnv(t, secretVars(t))
	if code := e.run("config", "check", "--json"); code != exitOK {
		t.Fatalf("exit code %d, stderr %q", code, e.stderr.String())
	}
	out := e.stdout.String()
	assertNoSecrets(t, out)
	res := decodeCheck(t, out)
	if !res.Valid || len(res.Problems) != 0 || res.Omitted != 0 || len(res.Keys) != len(config.Keys()) {
		t.Errorf("result: %+v", res)
	}
	for _, key := range []string{"sync.group_secret", "admin.password", "backup.key", "backup.s3.secret_key"} {
		got := entry(t, res, key)
		if !got.Secret || got.Value != config.Redacted {
			t.Errorf("%s: %+v", key, got)
		}
	}
	if got := entry(t, res, "backup.s3.secret_key"); got.Source != "env UDNS_BACKUP_S3_SECRET_KEY_FILE" {
		t.Errorf("source of a secret file: %q", got.Source)
	}
	// Fields of the contract, in this order.
	for _, field := range []string{`{"valid":true,"file":"","defaults":"host","problems":[],"omitted":0,"warnings":[`, `"keys":[{"key":"server.name","env":"UDNS_SERVER_NAME","value":"ns1.test","source":"default","secret":false}`} {
		if !strings.Contains(out, field) {
			t.Errorf("JSON does not contain %s:\n%s", field, out)
		}
	}
}

func TestConfigCheckWarnings(t *testing.T) {
	e := newTestEnv(t, nil)
	if code := e.run("config", "check"); code != exitOK {
		t.Fatalf("exit code %d, stderr %q", code, e.stderr.String())
	}
	if out := e.stdout.String(); !strings.Contains(out, "\nWarnings:\n  ") || !strings.Contains(out, "\n  backup.key is not set") {
		t.Errorf("warnings missing:\n%s", e.stdout.String())
	}
}

func TestConfigCheckInvalid(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	content := "dns:\n  listn: \":53\"\nsync:\n  group_secret: " + fixtureGroup + "\n"
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"UDNS_LOG_LEVEL": "loud", "UDNS_ADMIN_PASSWORD": fixtureAdmin}

	t.Run("text", func(t *testing.T) {
		e := newTestEnv(t, vars)
		if code := e.run("config", "check", "--config", file); code != exitFailure {
			t.Fatalf("exit code %d", code)
		}
		errOut := e.stderr.String()
		for _, want := range []string{"invalid configuration:", file + ":2:3: dns: unknown key in this section", "UDNS_LOG_LEVEL: log.level:"} {
			if !strings.Contains(errOut, want) {
				t.Errorf("stderr does not contain %q:\n%s", want, errOut)
			}
		}
		if e.stdout.String() != "" {
			t.Errorf("stdout: %q", e.stdout.String())
		}
		assertNoSecrets(t, errOut)
	})

	t.Run("json", func(t *testing.T) {
		e := newTestEnv(t, vars)
		if code := e.run("config", "check", "--json", "--config="+file); code != exitFailure {
			t.Fatalf("exit code %d", code)
		}
		out := e.stdout.String()
		assertNoSecrets(t, out, e.stderr.String())
		res := decodeCheck(t, out)
		if res.Valid || res.File != file || len(res.Problems) < 2 || len(res.Keys) != 0 || res.Warnings == nil {
			t.Errorf("result: %+v", res)
		}
		if p := res.Problems[0]; p.Where != file+":2:3" || p.Key != "dns" || !strings.HasPrefix(p.Message, "unknown key in this section") {
			t.Errorf("first problem: %+v", p)
		}
	})

	t.Run("missing explicit file", func(t *testing.T) {
		e := newTestEnv(t, map[string]string{"UDNS_CONFIG": filepath.Join(dir, "missing.yaml")})
		if code := e.run("config", "check"); code != exitFailure {
			t.Fatalf("exit code %d", code)
		}
		if !strings.Contains(e.stderr.String(), "missing.yaml") {
			t.Errorf("stderr: %q", e.stderr.String())
		}
	})
}

// TestConfigCheckExample checks that the commented example in deploy/examples is
// accepted (specs/016).
func TestConfigCheckExample(t *testing.T) {
	example, err := filepath.Abs(filepath.Join("..", "..", "deploy", "examples", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEnv(t, nil)
	delete(e.vars, "UDNS_DATA_DIR")
	delete(e.vars, "UDNS_METRICS_LISTEN")
	if code := e.run("config", "check", "--config", example); code != exitOK {
		t.Fatalf("the example is refused (exit code %d):\n%s", code, e.stderr.String())
	}
	if !strings.Contains(e.stdout.String(), "Configuration file: "+example+"\n") {
		t.Errorf("output:\n%s", e.stdout.String())
	}
}

func TestConfigCheckWriteError(t *testing.T) {
	for _, args := range [][]string{{"config", "check"}, {"config", "check", "--json"}} {
		e := newTestEnv(t, nil)
		e.sys.stdout = failingWriter{}
		if code := e.run(args...); code != exitFailure {
			t.Errorf("%v: exit code %d", args, code)
		}
		if !strings.Contains(e.stderr.String(), "write failed") {
			t.Errorf("%v: stderr %q", args, e.stderr.String())
		}
	}
}

func TestGroupSecret(t *testing.T) {
	seen := map[string]bool{}
	for range 3 {
		e := newTestEnv(t, nil)
		if code := e.run("group", "secret"); code != exitOK {
			t.Fatalf("exit code %d, stderr %q", code, e.stderr.String())
		}
		out := e.stdout.String()
		secret, ok := strings.CutSuffix(out, "\n")
		if !ok || strings.Contains(secret, "\n") {
			t.Fatalf("output is not one line: %q", out)
		}
		raw, err := hex.DecodeString(secret)
		if err != nil || len(raw) != 32 || secret != strings.ToLower(secret) {
			t.Fatalf("secret %q is not 32 bytes in lowercase hex: %v", secret, err)
		}
		if seen[secret] {
			t.Fatalf("secret repeated: %s", secret)
		}
		seen[secret] = true

		// The configuration accepts it, from a variable and from a file.
		dir := t.TempDir()
		file := filepath.Join(dir, "group.secret")
		if err := os.WriteFile(file, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, v := range []map[string]string{
			{"UDNS_SYNC_GROUP_SECRET": secret},
			{"UDNS_SYNC_GROUP_SECRET_FILE": file},
		} {
			check := newTestEnv(t, v)
			if code := check.run("config", "check", "--json"); code != exitOK {
				t.Fatalf("config refuses the secret (%v): %s", v, check.stdout.String())
			}
		}
	}
}

func TestGroupSecretJSON(t *testing.T) {
	e := newTestEnv(t, nil)
	if code := e.run("group", "secret", "--json"); code != exitOK {
		t.Fatalf("exit code %d", code)
	}
	var res map[string]string
	if err := json.Unmarshal([]byte(e.stdout.String()), &res); err != nil {
		t.Fatal(err)
	}
	if raw, err := hex.DecodeString(res["secret"]); err != nil || len(raw) != 32 || len(res) != 1 {
		t.Errorf("result %v: %v", res, err)
	}
}

func TestGroupSecretErrors(t *testing.T) {
	if _, err := newGroupSecret(iotest.ErrReader(errors.New("no entropy"))); err == nil {
		t.Error("newGroupSecret ignored a read error")
	}
	if _, err := newGroupSecret(bytes.NewReader(make([]byte, 31))); err == nil {
		t.Error("newGroupSecret accepted 31 bytes")
	}
	for _, args := range [][]string{{"group", "secret"}, {"group", "secret", "--json"}} {
		e := newTestEnv(t, nil)
		e.sys.stdout = failingWriter{}
		if code := e.run(args...); code != exitFailure || !strings.Contains(e.stderr.String(), "write failed") {
			t.Errorf("%v: exit code %d, stderr %q", args, code, e.stderr.String())
		}
	}
	e := newTestEnv(t, nil)
	if code := e.run("group", "secret", "extra"); code != exitUsage {
		t.Errorf("extra argument: exit code %d", code)
	}
}

func TestReadyURL(t *testing.T) {
	tests := map[string]string{
		":2055":              "http://127.0.0.1:2055/readyz",
		"0.0.0.0:2055":       "http://127.0.0.1:2055/readyz",
		"[::]:2055":          "http://[::1]:2055/readyz",
		"127.0.0.1:2055":     "http://127.0.0.1:2055/readyz",
		"[::1]:9000":         "http://[::1]:9000/readyz",
		"192.0.2.10:2055":    "http://192.0.2.10:2055/readyz",
		"localhost:2055":     "http://localhost:2055/readyz",
		"metrics.local:2055": "http://metrics.local:2055/readyz",
	}
	for in, want := range tests {
		got, err := readyURL(in)
		if err != nil || got != want {
			t.Errorf("readyURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	// The messages name the key, never its value (D-0053).
	for in, want := range map[string]string{
		"2055":                     "invalid metrics.listen: missing port in address",
		"[192.0.2.10:2055":         "invalid metrics.listen: missing ']' in address",
		"192.0.2.10:2055:1":        "invalid metrics.listen: too many colons in address",
		"192.0.2.10:0":             "metrics.listen uses port 0, which changes on every start",
		"[2001:db8::10]:0":         "metrics.listen uses port 0, which changes on every start",
		"secret-host.example:0":    "metrics.listen uses port 0, which changes on every start",
		"secret-host.example/2055": "invalid metrics.listen: missing port in address",
	} {
		_, err := readyURL(in)
		if err == nil || err.Error() != want {
			t.Errorf("readyURL(%q) error %v, want %q", in, err, want)
		}
	}
}

func TestCheckHealth(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusOK)
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		code := int(status.Load())
		if code == 0 {
			select {
			case <-block:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(code)
	}))
	defer srv.Close()
	defer close(block)
	addr := strings.TrimPrefix(srv.URL, "http://")

	// The server is local and answers at once; the generous timeouts only leave room for
	// a loaded machine.
	const answer = 10 * time.Second
	res := checkHealth(t.Context(), addr, answer)
	if !res.Ready || res.Status != 200 || res.Error != "" || res.URL != srv.URL+"/readyz" {
		t.Errorf("ready: %+v", res)
	}
	status.Store(http.StatusServiceUnavailable)
	res = checkHealth(t.Context(), addr, answer)
	if res.Ready || res.Status != 503 || !strings.Contains(res.Error, "answered HTTP 503") {
		t.Errorf("not ready: %+v", res)
	}
	status.Store(http.StatusFound)
	res = checkHealth(t.Context(), addr, answer)
	if res.Ready || res.Status != http.StatusFound {
		t.Errorf("redirect: %+v", res)
	}
	status.Store(0)
	res = checkHealth(t.Context(), addr, 50*time.Millisecond)
	if res.Ready || res.Status != 0 || !strings.Contains(res.Error, "no answer from") {
		t.Errorf("timeout: %+v", res)
	}

	res = checkHealth(t.Context(), "", time.Second)
	if res.Ready || !strings.Contains(res.Error, "metrics.listen is empty") {
		t.Errorf("off: %+v", res)
	}
	res = checkHealth(t.Context(), "bad", time.Second)
	if res.Ready || !strings.Contains(res.Error, "invalid metrics.listen") {
		t.Errorf("invalid: %+v", res)
	}
	// The local port of an open connection refuses connections, and no other server can take
	// it meanwhile.
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	res = checkHealth(t.Context(), conn.LocalAddr().String(), answer)
	if res.Ready || !strings.Contains(res.Error, "cannot reach") {
		t.Errorf("refused: %+v", res)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	res = checkHealth(canceled, addr, time.Second)
	if res.Ready || res.Error == "" {
		t.Errorf("canceled: %+v", res)
	}
}

func TestHealthcheckCommand(t *testing.T) {
	var ready atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	vars := map[string]string{"UDNS_METRICS_LISTEN": addr}

	ready.Store(true)
	e := newTestEnv(t, vars)
	if code := e.run("healthcheck", "--timeout", "10s"); code != exitOK || e.stdout.String() != "ready\n" {
		t.Errorf("ready: exit code %d, stdout %q, stderr %q", code, e.stdout.String(), e.stderr.String())
	}
	e = newTestEnv(t, vars)
	if code := e.run("healthcheck", "--json", "--timeout", "10s"); code != exitOK {
		t.Errorf("ready JSON: exit code %d", code)
	}
	if want := `{"ready":true,"url":"` + srv.URL + `/readyz","status":200,"error":""}` + "\n"; e.stdout.String() != want {
		t.Errorf("ready JSON: %q, want %q", e.stdout.String(), want)
	}

	ready.Store(false)
	e = newTestEnv(t, vars)
	if code := e.run("healthcheck", "--timeout", "10s"); code != exitFailure || !strings.Contains(e.stderr.String(), "not ready") ||
		e.stdout.String() != "" {
		t.Errorf("not ready: exit code %d, stdout %q, stderr %q", code, e.stdout.String(), e.stderr.String())
	}
	e = newTestEnv(t, vars)
	if code := e.run("healthcheck", "--json", "--timeout", "10s"); code != exitFailure || !strings.Contains(e.stdout.String(), `"ready":false`) {
		t.Errorf("not ready JSON: exit code %d, stdout %q", code, e.stdout.String())
	}

	e = newTestEnv(t, map[string]string{"UDNS_LOG_LEVEL": "loud"})
	if code := e.run("healthcheck"); code != exitFailure || !strings.Contains(e.stderr.String(), "invalid configuration") {
		t.Errorf("invalid configuration: exit code %d, stderr %q", code, e.stderr.String())
	}
	for _, timeout := range []string{"0s", "-1s"} {
		e = newTestEnv(t, vars)
		if code := e.run("healthcheck", "--timeout", timeout); code != exitUsage {
			t.Errorf("timeout %s: exit code %d", timeout, code)
		}
	}

	ready.Store(true)
	e = newTestEnv(t, vars)
	e.sys.stdout = failingWriter{}
	if code := e.run("healthcheck", "--timeout", "10s"); code != exitFailure || !strings.Contains(e.stderr.String(), "write failed") {
		t.Errorf("write error: exit code %d, stderr %q", code, e.stderr.String())
	}
}
