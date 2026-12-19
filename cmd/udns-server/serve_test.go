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
	"regexp"
	"slices"
	"strconv"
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

// waitRecord waits until out holds a log record with message msg, and returns the first
// one. The logger writes in the background, so a record shows up some time after the
// event that logs it; startTimeout is only a safety net.
func waitRecord(t *testing.T, out func() string, msg string) map[string]any {
	t.Helper()
	var r map[string]any
	waitFor(t, startTimeout, "the "+msg+" record", func() bool {
		r = record(t, out(), msg)
		return r != nil
	})
	return r
}

// waitStderr waits until the standard error of e contains want. A message that missed
// its own wait is still written by its goroutine, later.
func waitStderr(t *testing.T, e *testEnv, want string) {
	t.Helper()
	waitFor(t, startTimeout, "the standard error to contain "+strconv.Quote(want), func() bool {
		return strings.Contains(e.stderr.String(), want)
	})
}

// httpGet returns the status and body of a GET request.
func httpGet(t *testing.T, url string) (int, string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		return 0, "", err
	}
	// The server is local and answers at once; the timeout only stops a request that
	// never ends, with room for a loaded machine.
	client := &http.Client{Timeout: startTimeout, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

// startServe runs serve in a goroutine and waits until it is ready. It returns the
// metrics address and a channel with the exit code. When the port chosen by freePort
// was taken in the meantime, it tries again with another one.
func startServe(t *testing.T, e *testEnv, args ...string) (string, <-chan int) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		ready := make(chan string, 1)
		e.sys.started = func(addr string) { ready <- addr }
		done := make(chan int, 1)
		go func() { done <- e.run(append([]string{"serve"}, args...)...) }()
		select {
		case addr := <-ready:
			return addr, done
		case code := <-done:
			stderr := e.stderr.String()
			if code == exitFailure && e.freeListen && e.sys.stderr == e.stderr && portTaken(stderr) &&
				attempt < portAttempts {
				t.Logf("port taken, trying another one: %s", stderr)
				e.vars["UDNS_METRICS_LISTEN"] = "127.0.0.1:" + strconv.Itoa(freePort(t))
				e.retry()
				continue
			}
			t.Fatalf("serve ended with %d before starting: %s", code, stderr)
		case <-time.After(startTimeout):
			t.Fatal("serve did not start")
		}
		return "", nil
	}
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
	startTime := regexp.MustCompile(`(?m)^udns_process_start_time_seconds .*$`).FindString(body)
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

	// The logger writes in the background: wait for each record instead of reading the
	// output once (task 025).
	started := waitRecord(t, e.stdout.String, "started")
	if started["server"] != "ns1.test" || started["config"] != cfgFile || started["metrics"] != addr ||
		started["version"] == "" || started["pid"] == nil {
		t.Errorf("started record: %v", started)
	}
	waitRecord(t, e.stdout.String, "configuration warning")

	// SIGHUP applies the new log level and reports keys that need a restart.
	writeFile(t, cfgFile, "log:\n  level: debug\n  service: [stdout]\ndns:\n  listen: \":5353\"\n")
	e.signal(syscall.SIGHUP)
	if r := waitRecord(t, e.stdout.String, "configuration reloaded"); r["log_level"] != "debug" {
		t.Errorf("reload record: %v", r)
	}
	if r := waitRecord(t, e.stdout.String, "configuration changes need a restart to take effect"); r["settings"] != "dns.listen" {
		t.Errorf("restart record: %v", r)
	}

	// An invalid configuration is reported and the running one is kept.
	writeFile(t, cfgFile, "log:\n  level: loud\n")
	e.signal(syscall.SIGHUP)
	waitRecord(t, e.stdout.String, "configuration not reloaded; keeping the current one")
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
	if !e.released() {
		t.Error("signals were not released")
	}
	if !slices.Contains(e.ignored, os.Signal(syscall.SIGPIPE)) {
		t.Errorf("ignored signals %v, want SIGPIPE (D-0053)", e.ignored)
	}
	// The port is free again, and another server may already answer there: the one of this
	// test has its own start time.
	if _, body, err := httpGet(t, base+"/metrics"); err == nil && (startTime == "" || strings.Contains(body, startTime)) {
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
	if r := waitRecord(t, e.stdout.String, "configuration changes need a restart to take effect"); r["settings"] != "admin.password,backup.key" {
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
// is compared by value via config.RestartRequired, without revealing it.
func TestRestartKeysSecrets(t *testing.T) {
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
	if keys := config.RestartRequired(running, load(secrets(strings.Repeat("a1", 32), "first-password-17"))); len(keys) != 0 {
		t.Errorf("same secrets: %v", keys)
	}
	if keys := strings.Join(config.RestartRequired(running, load(secrets(strings.Repeat("b2", 32), "first-password-17"))), ","); keys != "backup.key" {
		t.Errorf("changed backup.key: %q", keys)
	}
	if keys := strings.Join(config.RestartRequired(running, load(secrets(strings.Repeat("a1", 32), "second-password-42"))), ","); keys != "admin.password" {
		t.Errorf("changed admin.password: %q", keys)
	}
}

// TestRestartKeysPosition reproduces the review of task 019: the position of a key in
// the file is no change. A comment on top moved every key, and the warning listed them
// all, secrets included; removing one key listed the keys below it too.
func TestRestartKeysPosition(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yaml")
	base := "server:\n  name: ns1.example.net\ndns:\n  listen: \":5353\"\nsync:\n  new_group: true\n" +
		"  group_secret: " + fixtureGroup + "\n" +
		"  group_secret_previous: previous-secret-value-0123456789abcdef\n" +
		"admin:\n  username: root\n  password: " + fixtureAdmin + "\n" +
		"backup:\n  key: \"" + fixtureBackup + "\"\nlog:\n  level: info\n"
	load := func(content string, vars map[string]string) *config.Config {
		t.Helper()
		writeFile(t, file, content)
		e := newTestEnv(t, vars)
		e.vars["UDNS_DATA_DIR"] = "/data" // the same in every reading
		e.vars["UDNS_METRICS_LISTEN"] = "127.0.0.1:2055"
		cfg, err := config.Load(e.sys.configOptions(file))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	running := load(base, nil)
	for _, tt := range []struct {
		name    string
		content string
		vars    map[string]string
		want    string
	}{
		{"same file", base, nil, ""},
		{"comment on top", "# udns-server\n\n" + base, nil, ""},
		{"blank lines and other indentation", strings.ReplaceAll(base, "\n  ", "\n    ") + "\n\n", nil, ""},
		{"previous secret removed is reloadable",
			strings.Replace(base, "  group_secret_previous: previous-secret-value-0123456789abcdef\n", "", 1), nil,
			""},
		{"backup key removed",
			strings.Replace(base, "backup:\n  key: \""+fixtureBackup+"\"\n", "", 1), nil,
			"backup.key"},
		{"same value from a variable", strings.Replace(base, "dns:\n  listen: \":5353\"\n", "", 1),
			map[string]string{"UDNS_DNS_LISTEN": ":5353"}, "dns.listen"},
		{"value changed below a comment", "# new port\n" + strings.Replace(base, ":5353", ":5354", 1), nil, "dns.listen"},
		{"geoip.file is reloadable", base + "geoip:\n  file: \"/tmp/country.mmdb\"\n", nil, ""},
		{"doh.enabled requires restart", base + "doh:\n  enabled: true\n", nil, "doh.enabled"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if keys := strings.Join(config.RestartRequired(running, load(tt.content, tt.vars)), ","); keys != tt.want {
				t.Errorf("keys %q, want %q", keys, tt.want)
			}
		})
	}
}

// gateWriter holds every write until release is closed, like a standard error whose
// reader comes back late, and then keeps what was written.
type gateWriter struct {
	entered chan struct{} // closed when the first write starts
	release chan struct{}
	once    sync.Once
	buf     syncBuffer
}

func newGateWriter() *gateWriter {
	return &gateWriter{entered: make(chan struct{}), release: make(chan struct{})}
}

func (w *gateWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return w.buf.Write(p)
}

// startFailures are the ways serve stops before it starts, with the exit code and the
// message of each.
var startFailures = []struct {
	name string
	vars map[string]string
	args []string
	code int
	want string
}{
	{"invalid configuration", map[string]string{"UDNS_LOG_LEVEL": "loud"}, []string{"serve"}, exitFailure,
		"udns-server serve: invalid configuration: UDNS_LOG_LEVEL: log.level:"},
	// /dev/null is not a folder on any system, so the folder of the logs cannot be made.
	{"logs cannot start", map[string]string{"UDNS_LOG_FILE_DIR": "/dev/null/logs"}, []string{"serve"}, exitFailure,
		"udns-server serve: cannot start the logs: log.file.dir: "},
	{"incorrect usage", nil, []string{"serve", "--bogus"}, exitUsage,
		"udns-server serve: flag provided but not defined: -bogus\nUsage: udns-server serve"},
	{"unexpected argument", nil, []string{"serve", "now"}, exitUsage, `udns-server serve: unexpected argument "now"`},
}

// TestServeStartErrorSlowStderr reproduces the review of task 019: the reader of the
// standard error comes back one second after serve fails to start, later than
// stderrWait. The message still gets there, because a failed start waits for it longer
// than stderrWait. The wait here is longer than startErrorWait, so that a loaded machine
// cannot make the test fail; that startErrorWait leaves the reader time to come back is
// checked on its own.
func TestServeStartErrorSlowStderr(t *testing.T) {
	if startErrorWait <= 2*time.Second || startErrorWait <= 4*stderrWait {
		t.Fatalf("startErrorWait is %v, too short for a reader that comes back after a second", startErrorWait)
	}
	for _, tt := range startFailures {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newTestEnv(t, tt.vars)
			e.sys.startWait = startTimeout
			w := newGateWriter()
			e.sys.stderr = w
			go func() {
				<-w.entered
				time.Sleep(time.Second) // the reader comes back late
				close(w.release)
			}()
			if code := e.runFor(startTimeout+endLimit, tt.args...); code != tt.code || !strings.Contains(w.buf.String(), tt.want) {
				t.Errorf("exit code %d, stderr %q", code, w.buf.String())
			}
		})
	}
}

// TestServeStartErrorStuckStderr checks that a failed start never leaves the process
// stuck on a standard error that nobody reads: the message waits startWait at most,
// and SIGTERM or SIGINT ends the wait at once, while SIGHUP does not.
func TestServeStartErrorStuckStderr(t *testing.T) {
	t.Parallel()
	for _, tt := range startFailures {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newTestEnv(t, tt.vars)
			stuck := &blockingWriter{release: make(chan struct{})}
			t.Cleanup(stuck.unblock)
			e.sys.stderr = stuck
			e.sys.startWait = 10 * time.Millisecond
			done := make(chan int, 1)
			go func() { done <- e.run(tt.args...) }()
			if code := waitEnd(t, done); code != tt.code {
				t.Errorf("exit code %d", code)
			}
		})

		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
			t.Run(tt.name+" "+signalName(sig), func(t *testing.T) {
				t.Parallel()
				e := newTestEnv(t, tt.vars)
				stuck := &blockingWriter{release: make(chan struct{})}
				t.Cleanup(stuck.unblock)
				e.sys.stderr = stuck
				e.sys.startWait = time.Hour
				done := make(chan int, 1)
				go func() { done <- e.run(tt.args...) }()
				// SIGHUP is handled too, or it would end the process (task 029).
				waitFor(t, startTimeout, "the subscription to SIGTERM, SIGINT and SIGHUP", e.subscribed)
				e.signal(syscall.SIGHUP)
				select {
				case code := <-done:
					t.Fatalf("SIGHUP ended the wait, with exit code %d", code)
				case <-time.After(50 * time.Millisecond):
				}
				e.signal(sig)
				if code := waitEnd(t, done); code != tt.code {
					t.Errorf("exit code %d", code)
				}
				if !e.released() {
					t.Error("signals were not released")
				}
			})
		}
	}
}

// TestServeMetricsErrorStuckStderr ends, with SIGTERM, the wait for the message of a
// metrics address already in use; the logs are still written.
func TestServeMetricsErrorStuckStderr(t *testing.T) {
	t.Parallel()
	lc := net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	e := newTestEnv(t, map[string]string{"UDNS_METRICS_LISTEN": ln.Addr().String(), "UDNS_LOG_SERVICE": "stdout"})
	stuck := &blockingWriter{release: make(chan struct{})}
	t.Cleanup(stuck.unblock)
	e.sys.stderr = stuck
	e.sys.startWait = time.Hour
	done := make(chan int, 1)
	go func() { done <- e.run("serve") }()
	waitRecord(t, e.stdout.String, "cannot start the metrics endpoint")
	e.signal(syscall.SIGTERM)
	if code := waitEnd(t, done); code != exitFailure {
		t.Errorf("exit code %d", code)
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
		if code := e.runWithin("serve"); code != exitFailure || !strings.Contains(e.stderr.String(), "serve: invalid configuration") {
			t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
		}
	})

	t.Run("logs cannot start", func(t *testing.T) {
		notDir := filepath.Join(t.TempDir(), "file")
		writeFile(t, notDir, "")
		e := newTestEnv(t, map[string]string{"UDNS_LOG_FILE_DIR": notDir})
		if code := e.runWithin("serve"); code != exitFailure || !strings.Contains(e.stderr.String(), "cannot start the logs: log.file.dir: ") ||
			!strings.Contains(e.stderr.String(), notDir) {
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
		if code := e.runWithin("serve"); code != exitFailure {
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
	if elapsed > 10*time.Second || elapsed < flushLimit {
		t.Errorf("shutdown took %v; want between %v and 10s", elapsed, flushLimit)
	}
	waitStderr(t, e, "the logs were not fully written within 5s")
	waitStderr(t, e, "udns-server serve: log records lost: destination stdout: ")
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
	e.listenAnywhere() // startServe cannot read in the stuck outputs that a port was taken
	_, done := startServe(t, e)

	begin := time.Now()
	e.signal(syscall.SIGTERM)
	code := waitExit(t, done)
	elapsed := time.Since(begin)
	t.Logf("shutdown with stuck standard output and standard error took %v", elapsed)
	if code != exitOK {
		t.Errorf("exit code %d", code)
	}
	if elapsed > 10*time.Second || elapsed < flushLimit {
		t.Errorf("shutdown took %v; want between %v and 10s", elapsed, flushLimit)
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
	waitFor(t, startTimeout, "the watchdog", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.exits) == 1 && e.exits[0] == exitFailure
	})
	// The watchdog waits watchdogWait for its message; the bound here only leaves room
	// for a loaded machine.
	if elapsed := time.Since(begin); elapsed > 10*time.Second {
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
		if elapsed := time.Since(begin); elapsed > 10*time.Second {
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
	waitStderr(t, e, "shutdown took longer than 1ms")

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
	n, err := newHTTPErrorLog(l, "metrics endpoint").Write([]byte("http: some error\n"))
	if err != nil || n != 17 {
		t.Errorf("Write = %d, %v", n, err)
	}
	// Anybody who tries the port of HTTPS makes one of these: only with the level debug.
	if _, err := newHTTPErrorLog(l, "HTTPS service").Write([]byte("http: TLS handshake error from 192.0.2.1:5: EOF\n")); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), ulog.FlushTimeout)
	defer cancel()
	if err := l.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if r := record(t, out.String(), "metrics endpoint error"); r == nil || r["error"] != "http: some error" ||
		r["level"] != "warn" {
		t.Errorf("record: %v", r)
	}
	if hasRecord(t, out.String(), "HTTPS service error") {
		t.Error("the error of a client is in the log")
	}
}

func TestHTTPErrorLogRateLimit(t *testing.T) {
	out := &syncBuffer{}
	l, err := ulog.New(ulog.Options{Server: "ns1.test", Level: ulog.LevelDebug, Service: []ulog.Destination{ulog.DestStdout}, Stdout: out})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h := newHTTPErrorLog(l, "HTTPS service")
	h.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}

	// Burst of 200 HTTP/2 warn errors must emit exactly 64 warnings.
	warnLine := []byte("http2: server: error reading preface from client 198.51.100.1:12345: EOF\n")
	for range 200 {
		n, err := h.Write(warnLine)
		if err != nil || n != len(warnLine) {
			t.Fatalf("Write warn = (%d, %v), want (%d, nil)", n, err, len(warnLine))
		}
	}

	// TLS handshake errors remain at debug level and do not consume warning tokens.
	tlsLine := []byte("http: TLS handshake error from 198.51.100.2:443: EOF\n")
	for range 5 {
		if _, err := h.Write(tlsLine); err != nil {
			t.Fatalf("Write tls = %v", err)
		}
	}

	// Advance clock by +1s and write 40 more warnings -> exactly 16 more (80 total).
	mu.Lock()
	clock = clock.Add(time.Second)
	mu.Unlock()
	for range 40 {
		if _, err := h.Write(warnLine); err != nil {
			t.Fatalf("Write warn after +1s = %v", err)
		}
	}

	// Backward clock jump does not grant extra tokens when bucket is empty.
	mu.Lock()
	clock = clock.Add(-5 * time.Second)
	mu.Unlock()
	for range 10 {
		if _, err := h.Write(warnLine); err != nil {
			t.Fatalf("Write warn after backward jump = %v", err)
		}
	}

	// Concurrent writers must remain race-free.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = h.Write(warnLine)
			}
		}()
	}
	wg.Wait()

	// Zero-value now fallback works safely without panicking.
	fallback := &httpErrorLog{logger: l, service: "fallback service"}
	if _, err := fallback.Write([]byte("http: fallback error\n")); err != nil {
		t.Fatalf("fallback Write = %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), ulog.FlushTimeout)
	defer cancel()
	if err := l.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}

	var warnCount, debugCount int
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		if rec["msg"] != "HTTPS service error" {
			continue
		}
		switch rec["level"] {
		case "warn":
			warnCount++
		case "debug":
			debugCount++
		}
	}
	if warnCount != 80 {
		t.Fatalf("HTTPS service warn count = %d, want 80 (burst 64 + 16 after 1s)", warnCount)
	}
	if debugCount != 5 {
		t.Fatalf("HTTPS service debug (TLS handshake) count = %d, want 5", debugCount)
	}
}
