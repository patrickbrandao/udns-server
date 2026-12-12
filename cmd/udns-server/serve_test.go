package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// startTimeout bounds the wait for serve to start, generous for the race detector.
const startTimeout = 30 * time.Second

// records parses the JSON log lines of out.
func records(t *testing.T, out string) []map[string]any {
	t.Helper()
	var list []map[string]any
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		var r map[string]any
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", sc.Text(), err)
		}
		list = append(list, r)
	}
	return list
}

// record returns the first log record with message msg, or nil.
func record(t *testing.T, out, msg string) map[string]any {
	t.Helper()
	for _, r := range records(t, out) {
		if r["msg"] == msg {
			return r
		}
	}
	return nil
}

func hasRecord(t *testing.T, out, msg string) bool {
	t.Helper()
	return record(t, out, msg) != nil
}

// httpGet returns the status and body of a GET request.
func httpGet(t *testing.T, url string) (int, string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		return 0, "", err
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

// startServe runs serve in a goroutine and waits until it is ready. It returns the
// metrics address and a channel with the exit code.
func startServe(t *testing.T, e *testEnv, args ...string) (string, <-chan int) {
	t.Helper()
	ready := make(chan string, 1)
	e.sys.started = func(addr string) { ready <- addr }
	done := make(chan int, 1)
	go func() { done <- e.run(append([]string{"serve"}, args...)...) }()
	select {
	case addr := <-ready:
		return addr, done
	case code := <-done:
		t.Fatalf("serve ended with %d before starting: %s", code, e.stderr.String())
	case <-time.After(startTimeout):
		t.Fatal("serve did not start")
	}
	return "", nil
}

func waitExit(t *testing.T, done <-chan int) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(startTimeout):
		t.Fatal("serve did not stop")
	}
	return -1
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestServe(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, cfgFile, "log:\n  level: info\n  service: [stdout]\n")
	e := newTestEnv(t, nil)
	addr, done := startServe(t, e, "--config", cfgFile)
	if addr != e.vars["UDNS_METRICS_LISTEN"] {
		t.Errorf("metrics address = %q, want %q", addr, e.vars["UDNS_METRICS_LISTEN"])
	}

	base := "http://" + addr
	for path, want := range map[string]string{"/healthz": "ok\n", "/readyz": "ready\n"} {
		code, body, err := httpGet(t, base+path)
		if err != nil || code != 200 || body != want {
			t.Errorf("%s: %d %q %v", path, code, body, err)
		}
	}
	code, body, err := httpGet(t, base+"/metrics")
	if err != nil || code != 200 {
		t.Fatalf("/metrics: %d %v", code, err)
	}
	for _, want := range []string{
		"udns_ready 1\n",
		`udns_build_info{version="`,
		"udns_process_start_time_seconds ",
		`udns_log_queue_dropped_total{queue="general"} 0`,
		`udns_log_destination_written_total{destination="stdout"} `,
		`udns_log_destination_dropped_total{destination="file"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics does not contain %q:\n%s", want, body)
		}
	}

	started := record(t, e.stdout.String(), "started")
	if started == nil || started["server"] != "ns1.test" || started["config"] != cfgFile || started["metrics"] != addr ||
		started["version"] == "" || started["pid"] == nil {
		t.Errorf("started record: %v", started)
	}
	if record(t, e.stdout.String(), "configuration warning") == nil {
		t.Error("configuration warnings are not logged")
	}

	// SIGHUP applies the new log level and reports keys that need a restart.
	writeFile(t, cfgFile, "log:\n  level: debug\n  service: [stdout]\ndns:\n  listen: \":5353\"\n")
	e.signal(syscall.SIGHUP)
	waitFor(t, startTimeout, "the reload", func() bool { return hasRecord(t, e.stdout.String(), "configuration reloaded") })
	if r := record(t, e.stdout.String(), "configuration reloaded"); r["log_level"] != "debug" {
		t.Errorf("reload record: %v", r)
	}
	waitFor(t, startTimeout, "the restart warning", func() bool {
		return hasRecord(t, e.stdout.String(), "configuration changes need a restart to take effect")
	})
	if r := record(t, e.stdout.String(), "configuration changes need a restart to take effect"); r["keys"] != "dns.listen" {
		t.Errorf("restart record: %v", r)
	}

	// An invalid configuration is reported and the running one is kept.
	writeFile(t, cfgFile, "log:\n  level: loud\n")
	e.signal(syscall.SIGHUP)
	waitFor(t, startTimeout, "the failed reload", func() bool {
		return hasRecord(t, e.stdout.String(), "configuration not reloaded; keeping the current one")
	})
	if code, _, err := httpGet(t, base+"/readyz"); err != nil || code != 200 {
		t.Errorf("/readyz after a failed reload: %d %v", code, err)
	}

	e.signal(syscall.SIGTERM)
	if code := waitExit(t, done); code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	out := e.stdout.String()
	if r := record(t, out, "stopping"); r == nil || r["signal"] != "SIGTERM" {
		t.Errorf("stopping record: %v", r)
	}
	if r := record(t, out, "stopped"); r == nil || r["shutdown_ms"] == nil {
		t.Errorf("stopped record: %v", r)
	}
	if !e.stopped {
		t.Error("signals were not released")
	}
	if !slices.Contains(e.ignored, os.Signal(syscall.SIGPIPE)) {
		t.Errorf("ignored signals %v, want SIGPIPE (D-0053)", e.ignored)
	}
	if _, _, err := httpGet(t, base+"/healthz"); err == nil {
		t.Error("the metrics endpoint still answers after shutdown")
	}
	if e.stderr.String() != "" {
		t.Errorf("stderr: %q", e.stderr.String())
	}
}

// TestServeReloadSecrets reproduces the review of task 005: on SIGHUP, a secret whose
// value changed in its file is listed by name among the keys that need a restart, and
// no secret value is ever logged.
func TestServeReloadSecrets(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "backup.key")
	passwordFile := filepath.Join(dir, "admin.password")
	oldKey, newKey := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	oldPassword, newPassword := "first-password-17", "second-password-42"
	writeFile(t, keyFile, oldKey)
	writeFile(t, passwordFile, oldPassword)
	cfgFile := filepath.Join(dir, "config.yaml")
	writeFile(t, cfgFile, "log:\n  service: [stdout]\nbackup:\n  key_file: "+keyFile+
		"\nadmin:\n  username: root\n  password_file: "+passwordFile+"\n")
	e := newTestEnv(t, nil)
	_, done := startServe(t, e, "--config", cfgFile)

	writeFile(t, keyFile, newKey)
	writeFile(t, passwordFile, newPassword)
	e.signal(syscall.SIGHUP)
	const warning = "configuration changes need a restart to take effect"
	waitFor(t, startTimeout, "the restart warning", func() bool { return hasRecord(t, e.stdout.String(), warning) })
	if r := record(t, e.stdout.String(), warning); r["keys"] != "admin.password,backup.key" {
		t.Errorf("restart record: %v", r)
	}

	e.signal(syscall.SIGTERM)
	if code := waitExit(t, done); code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	for _, secret := range []string{oldKey, newKey, oldPassword, newPassword} {
		if strings.Contains(e.stdout.String(), secret) || strings.Contains(e.stderr.String(), secret) {
			t.Errorf("a secret value was logged:\n%s%s", e.stdout.String(), e.stderr.String())
		}
	}
}

// TestRestartKeysSecrets covers the comparison of secrets on SIGHUP: every secret key
// is compared by value, without revealing it.
func TestRestartKeysSecrets(t *testing.T) {
	for _, k := range config.Keys() {
		if _, ok := secretKeys[k.Key]; ok != k.Secret {
			t.Errorf("%s: secret %v, in secretKeys %v", k.Key, k.Secret, ok)
		}
	}
	for key := range secretKeys {
		found := false
		for _, k := range config.Keys() {
			found = found || k.Key == key
		}
		if !found {
			t.Errorf("secretKeys has %s, which is not a configuration key", key)
		}
	}

	load := func(vars map[string]string) *config.Config {
		t.Helper()
		e := newTestEnv(t, vars)
		e.vars["UDNS_DATA_DIR"] = "/data" // the same in every reading
		e.vars["UDNS_METRICS_LISTEN"] = "127.0.0.1:2055"
		cfg, err := config.Load(e.sys.configOptions(""))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	secrets := func(key, password string) map[string]string {
		return map[string]string{
			"UDNS_SYNC_NEW_GROUP": "true", "UDNS_SYNC_GROUP_SECRET": strings.Repeat("g", 32),
			"UDNS_ADMIN_USERNAME": "root", "UDNS_ADMIN_PASSWORD": password, "UDNS_BACKUP_KEY": key,
		}
	}
	running := load(secrets(strings.Repeat("a1", 32), "first-password-17"))
	if keys := restartKeys(running, load(secrets(strings.Repeat("a1", 32), "first-password-17"))); len(keys) != 0 {
		t.Errorf("same secrets: %v", keys)
	}
	if keys := strings.Join(restartKeys(running, load(secrets(strings.Repeat("b2", 32), "first-password-17"))), ","); keys != "backup.key" {
		t.Errorf("changed backup.key: %q", keys)
	}
	if keys := strings.Join(restartKeys(running, load(secrets(strings.Repeat("a1", 32), "second-password-42"))), ","); keys != "admin.password" {
		t.Errorf("changed admin.password: %q", keys)
	}
}

func TestServeMetricsOff(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, cfgFile, "metrics:\n  listen: \"\"\nlog:\n  service: [stdout, file]\n")
	e := newTestEnv(t, nil)
	delete(e.vars, "UDNS_METRICS_LISTEN")
	addr, done := startServe(t, e, "--config", cfgFile)
	if addr != "" {
		t.Errorf("metrics address = %q with metrics.listen empty", addr)
	}
	e.signal(syscall.SIGINT)
	if code := waitExit(t, done); code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	if r := record(t, e.stdout.String(), "stopping"); r == nil || r["signal"] != "SIGINT" {
		t.Errorf("stopping record: %v", r)
	}
	// The file destination received every record too.
	data, err := os.ReadFile(filepath.Join(e.vars["UDNS_DATA_DIR"], "logs", "service.log"))
	if err != nil || !hasRecord(t, string(data), "stopped") {
		t.Errorf("service.log: %v\n%s", err, data)
	}
}

func TestServeFailures(t *testing.T) {
	t.Run("invalid configuration", func(t *testing.T) {
		e := newTestEnv(t, map[string]string{"UDNS_LOG_LEVEL": "loud"})
		if code := e.run("serve"); code != exitFailure || !strings.Contains(e.stderr.String(), "serve: invalid configuration") {
			t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
		}
	})

	t.Run("logs cannot start", func(t *testing.T) {
		notDir := filepath.Join(t.TempDir(), "file")
		writeFile(t, notDir, "")
		e := newTestEnv(t, map[string]string{"UDNS_LOG_FILE_DIR": notDir})
		if code := e.run("serve"); code != exitFailure || !strings.Contains(e.stderr.String(), "cannot start the logs") {
			t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
		}
	})

	t.Run("metrics port in use", func(t *testing.T) {
		lc := net.ListenConfig{}
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		e := newTestEnv(t, map[string]string{"UDNS_METRICS_LISTEN": ln.Addr().String(), "UDNS_LOG_SERVICE": "stdout"})
		if code := e.run("serve"); code != exitFailure {
			t.Errorf("exit code %d", code)
		}
		if !strings.Contains(e.stderr.String(), "cannot start the metrics endpoint") {
			t.Errorf("stderr %q", e.stderr.String())
		}
		// The error is logged, and the logs are written before the process ends.
		if !hasRecord(t, e.stdout.String(), "cannot start the metrics endpoint") {
			t.Errorf("stdout %q", e.stdout.String())
		}
	})
}

// blockingWriter blocks every write until released, like a standard output that
// nobody reads.
type blockingWriter struct {
	release chan struct{}
	once    sync.Once
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	<-w.release
	return len(p), nil
}

func (w *blockingWriter) unblock() { w.once.Do(func() { close(w.release) }) }

// TestServeStuckStdout stops the server while its standard output is stuck: the other
// destination still gets every record, and the shutdown ends after the flush limit.
func TestServeStuckStdout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the log flush limit")
	}
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file"})
	stuck := &blockingWriter{release: make(chan struct{})}
	t.Cleanup(stuck.unblock)
	e.sys.stdout = stuck
	_, done := startServe(t, e)

	begin := time.Now()
	e.signal(syscall.SIGTERM)
	code := waitExit(t, done)
	elapsed := time.Since(begin)
	t.Logf("shutdown with a stuck standard output took %v", elapsed)
	if code != exitOK {
		t.Errorf("exit code %d", code)
	}
	if elapsed > 10*time.Second || elapsed < ulog.FlushTimeout {
		t.Errorf("shutdown took %v; want between %v and 10s", elapsed, ulog.FlushTimeout)
	}
	if !strings.Contains(e.stderr.String(), "the logs were not fully written within 5s") {
		t.Errorf("stderr %q", e.stderr.String())
	}
	data, err := os.ReadFile(filepath.Join(e.vars["UDNS_DATA_DIR"], "logs", "service.log"))
	if err != nil || !hasRecord(t, string(data), "stopped") {
		t.Errorf("service.log: %v\n%s", err, data)
	}
}

// TestServeStuckOutputs reproduces the review of task 005 in the process itself: with
// the standard output and the standard error stuck, the shutdown still ends after the
// flush limit, within 10 seconds, with exit code 0 and without the watchdog.
func TestServeStuckOutputs(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the log flush limit")
	}
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file"})
	stuck := &blockingWriter{release: make(chan struct{})}
	t.Cleanup(stuck.unblock)
	e.sys.stdout = stuck
	e.sys.stderr = stuck
	_, done := startServe(t, e)

	begin := time.Now()
	e.signal(syscall.SIGTERM)
	code := waitExit(t, done)
	elapsed := time.Since(begin)
	t.Logf("shutdown with stuck standard output and standard error took %v", elapsed)
	if code != exitOK {
		t.Errorf("exit code %d", code)
	}
	if elapsed > 10*time.Second || elapsed < ulog.FlushTimeout {
		t.Errorf("shutdown took %v; want between %v and 10s", elapsed, ulog.FlushTimeout)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.exits) != 0 {
		t.Errorf("the watchdog fired: %v", e.exits)
	}
}

// TestWatchdogStuckStderr checks that the watchdog ends the process in time even when
// its message cannot be written.
func TestWatchdogStuckStderr(t *testing.T) {
	e := newTestEnv(t, nil)
	stuck := &blockingWriter{release: make(chan struct{})}
	t.Cleanup(stuck.unblock)
	e.sys.stderr = stuck
	begin := time.Now()
	timer := startWatchdog(e.sys, 10*time.Millisecond)
	defer timer.Stop()
	waitFor(t, 5*time.Second, "the watchdog", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.exits) == 1 && e.exits[0] == exitFailure
	})
	if elapsed := time.Since(begin); elapsed > 2*time.Second {
		t.Errorf("the watchdog took %v with a stuck standard error", elapsed)
	}
}

func TestWarnf(t *testing.T) {
	e := newTestEnv(t, nil)
	if !e.sys.warnf(time.Minute, "%s: %d\n", "message", 1) || e.stderr.String() != "message: 1\n" {
		t.Errorf("stderr %q", e.stderr.String())
	}

	// A stuck standard error delays a message by its own limit only.
	stuck := &blockingWriter{release: make(chan struct{})}
	t.Cleanup(stuck.unblock)
	e.sys.stderr = stuck
	for range 2 {
		begin := time.Now()
		if e.sys.warnf(20*time.Millisecond, "lost\n") {
			t.Error("warnf reported a stuck write as written")
		}
		if elapsed := time.Since(begin); elapsed > 2*time.Second {
			t.Errorf("warnf waited %v", elapsed)
		}
	}
}

func TestWatchdog(t *testing.T) {
	e := newTestEnv(t, nil)
	timer := startWatchdog(e.sys, time.Millisecond)
	defer timer.Stop()
	waitFor(t, startTimeout, "the watchdog", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.exits) == 1 && e.exits[0] == exitFailure
	})
	if !strings.Contains(e.stderr.String(), "shutdown took longer than 1ms") {
		t.Errorf("stderr %q", e.stderr.String())
	}

	// A watchdog stopped in time does nothing.
	e = newTestEnv(t, nil)
	if !startWatchdog(e.sys, time.Hour).Stop() {
		t.Error("watchdog fired")
	}
}

func TestLogOptions(t *testing.T) {
	e := newTestEnv(t, map[string]string{
		"UDNS_LOG_LEVEL":          "warn",
		"UDNS_LOG_SERVICE":        "stdout,syslog-remote",
		"UDNS_LOG_QUERY":          "file,syslog",
		"UDNS_LOG_SYSLOG_ADDRESS": "tls://logs.example.net:6514",
		"UDNS_LOG_FILE_MAX_SIZE":  "10MB",
		"UDNS_LOG_FILE_MAX_AGE":   "2d",
	})
	cfg, err := config.Load(e.sys.configOptions(""))
	if err != nil {
		t.Fatal(err)
	}
	opts := logOptions(cfg, io.Discard)
	if opts.Server != "ns1.test" || opts.Level != ulog.LevelWarn || opts.Remote.Address != "tls://logs.example.net:6514" ||
		opts.File.Dir != filepath.Join(e.vars["UDNS_DATA_DIR"], "logs") || opts.File.MaxSize != 10<<20 ||
		opts.File.MaxAge != 48*time.Hour || opts.Stdout != io.Discard || opts.Security != nil {
		t.Errorf("options: %+v", opts)
	}
	if strings.Join(destNames(opts.Service), ",") != "stdout,syslog-remote" ||
		strings.Join(destNames(opts.Query), ",") != "file,syslog" ||
		strings.Join(destNames(opts.Debug), ",") != "file" {
		t.Errorf("destinations: %v %v %v", opts.Service, opts.Query, opts.Debug)
	}

	for in, want := range map[config.LogLevel]ulog.Level{
		config.LevelDebug: ulog.LevelDebug, config.LevelInfo: ulog.LevelInfo,
		config.LevelWarn: ulog.LevelWarn, config.LevelError: ulog.LevelError,
	} {
		if got := logLevel(in); got != want {
			t.Errorf("logLevel(%q) = %v, want %v", in, got, want)
		}
	}
}

func destNames(list []ulog.Destination) []string {
	var names []string
	for _, d := range list {
		names = append(names, string(d))
	}
	return names
}

func TestSignalName(t *testing.T) {
	for sig, want := range map[os.Signal]string{
		syscall.SIGTERM: "SIGTERM", syscall.SIGINT: "SIGINT", syscall.SIGHUP: "SIGHUP", syscall.SIGUSR1: syscall.SIGUSR1.String(),
	} {
		if got := signalName(sig); got != want {
			t.Errorf("signalName(%v) = %q, want %q", sig, got, want)
		}
	}
}

func TestHTTPErrorLog(t *testing.T) {
	out := &syncBuffer{}
	l, err := ulog.New(ulog.Options{Server: "ns1.test", Service: []ulog.Destination{ulog.DestStdout}, Stdout: out})
	if err != nil {
		t.Fatal(err)
	}
	n, err := httpErrorLog{l}.Write([]byte("http: TLS handshake error\n"))
	if err != nil || n != 26 {
		t.Errorf("Write = %d, %v", n, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), ulog.FlushTimeout)
	defer cancel()
	if err := l.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if r := record(t, out.String(), "metrics endpoint error"); r == nil || r["error"] != "http: TLS handshake error" ||
		r["level"] != "warn" {
		t.Errorf("record: %v", r)
	}
}
