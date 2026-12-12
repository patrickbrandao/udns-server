//go:build linux || darwin

package main

// These tests run the real process: the test binary executes itself as udns-server
// serve (see TestMain), receives real signals and writes to real destinations.

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// childEnv makes the test binary run main() instead of the tests. The name does not
// start with UDNS_, which the configuration would refuse as unknown.
const childEnv = "GO_TEST_UDNS_SERVER_MAIN"

// shutdownDeadline is the limit of specs/016 for the shutdown.
const shutdownDeadline = 10 * time.Second

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// stopTimeout bounds the wait for a child that does not end after a signal; the test
// then kills it and fails.
const stopTimeout = 30 * time.Second

// child is a udns-server serve process started by a test.
type child struct {
	cmd     *exec.Cmd
	dataDir string
	url     string
	stdout  *syncBuffer // nil when the standard output is a file given by the test
	stderr  *syncBuffer // nil when the standard error is a file given by the test

	done    chan struct{} // closed when the process has ended
	waitErr error         // result of Wait, set before done is closed
}

// childEnviron returns the environment of a child: the one of the test without UDNS_*
// variables, then the variables of the child and vars. The last value of a repeated
// variable wins.
func childEnviron(dataDir, port string, vars map[string]string) []string {
	// The race detector sleeps for a second at exit by default; the shutdown measured
	// here is the server's own.
	gorace := "atexit_sleep_ms=0"
	env := []string{childEnv + "=1"}
	for _, kv := range os.Environ() {
		switch {
		case strings.HasPrefix(kv, "GORACE="):
			gorace = strings.TrimPrefix(kv, "GORACE=") + " " + gorace
		case !strings.HasPrefix(kv, "UDNS_") && !strings.HasPrefix(kv, childEnv+"="):
			env = append(env, kv)
		}
	}
	env = append(env, "GORACE="+gorace)
	env = append(env, "UDNS_DATA_DIR="+dataDir, "UDNS_METRICS_LISTEN=127.0.0.1:"+port, "UDNS_SERVER_NAME=child.test")
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	return env
}

// startChild starts serve with the given variables, on top of a clean environment
// without UDNS_* variables, and waits until /readyz answers 200. A nil stdout or stderr
// is collected in child.stdout or child.stderr.
func startChild(t *testing.T, vars map[string]string, stdout, stderr *os.File) *child {
	t.Helper()
	c := &child{dataDir: t.TempDir(), done: make(chan struct{})}
	port := strconv.Itoa(freePort(t))
	c.url = "http://127.0.0.1:" + port
	env := childEnviron(c.dataDir, port, vars)
	if dir, ok := vars["UDNS_DATA_DIR"]; ok {
		c.dataDir = dir
	}

	//nolint:gosec // runs the test binary itself, with fixed arguments
	c.cmd = exec.CommandContext(t.Context(), os.Args[0], "serve")
	c.cmd.Env = env
	if stdout != nil {
		c.cmd.Stdout = stdout
	} else {
		c.stdout = &syncBuffer{}
		c.cmd.Stdout = c.stdout
	}
	if stderr != nil {
		c.cmd.Stderr = stderr
	} else {
		c.stderr = &syncBuffer{}
		c.cmd.Stderr = c.stderr
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		c.waitErr = c.cmd.Wait()
		close(c.done)
	}()
	t.Cleanup(func() {
		if !c.exited() {
			_ = c.cmd.Process.Kill()
		}
		<-c.done
	})

	waitFor(t, startTimeout, "the child to be ready", func() bool {
		if c.exited() {
			t.Fatalf("the child ended before being ready: %v", c.waitErr)
		}
		code, _, err := httpGet(t, c.url+"/readyz")
		return err == nil && code == 200
	})
	return c
}

// exited reports whether the process has ended.
func (c *child) exited() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// exitCode returns the exit code of an ended process, or -1 when a signal ended it.
func (c *child) exitCode(t *testing.T) int {
	t.Helper()
	var exitErr *exec.ExitError
	switch {
	case c.waitErr == nil:
		return 0
	case errors.As(c.waitErr, &exitErr):
		return exitErr.ExitCode()
	}
	t.Fatalf("wait: %v", c.waitErr)
	return -1
}

// stop sends sig and returns the exit code and how long the process took to end. A
// process still running after stopTimeout is killed, and the test fails.
func (c *child) stop(t *testing.T, sig os.Signal) (int, time.Duration) {
	t.Helper()
	begin := time.Now()
	if err := c.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(stopTimeout)
	defer timer.Stop()
	select {
	case <-c.done:
	case <-timer.C:
		_ = c.cmd.Process.Kill()
		<-c.done
		t.Fatalf("the process was still running %v after %s", stopTimeout, signalName(sig))
	}
	return c.exitCode(t), time.Since(begin)
}

// stderrText returns what the process wrote to a collected standard error.
func (c *child) stderrText() string {
	if c.stderr == nil {
		return ""
	}
	return c.stderr.String()
}

func (c *child) serviceLog(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(c.dataDir, "logs", "service.log"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestProcessShutdown stops the real process with SIGTERM and with SIGINT, and checks
// that it ends within 10 seconds with every record written to both destinations.
func TestProcessShutdown(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(signalName(sig), func(t *testing.T) {
			t.Parallel()
			c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file"}, nil, nil)

			// SIGHUP does not stop the process.
			if err := c.cmd.Process.Signal(syscall.SIGHUP); err != nil {
				t.Fatal(err)
			}
			waitRecord(t, c.stdout.String, "configuration reloaded")

			code, elapsed := c.stop(t, sig)
			t.Logf("%s: process ended in %v", signalName(sig), elapsed)
			if code != exitOK {
				t.Errorf("exit code %d, stderr %q", code, c.stderrText())
			}
			if elapsed > shutdownDeadline {
				t.Errorf("shutdown took %v, more than %v", elapsed, shutdownDeadline)
			}
			for name, out := range map[string]string{"stdout": c.stdout.String(), "service.log": c.serviceLog(t)} {
				if r := record(t, out, "stopping"); r == nil || r["signal"] != signalName(sig) {
					t.Errorf("%s: stopping record %v", name, r)
				}
				if !hasRecord(t, out, "stopped") {
					t.Errorf("%s: no stopped record:\n%s", name, out)
				}
			}
			if c.stderrText() != "" {
				t.Errorf("stderr: %q", c.stderrText())
			}
		})
	}
}

// fullPipe returns a pipe whose buffer is already full, so that the next write to w
// blocks until somebody reads r, which nobody does.
func fullPipe(t *testing.T) (r, w *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	chunk := make([]byte, 4096)
	for {
		if err := w.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Skipf("pipe without deadlines: %v", err)
		}
		if _, err := w.Write(chunk); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return r, w
			}
			t.Fatal(err)
		}
	}
}

// TestProcessShutdownStuckStdout stops the real process while its standard output is
// a pipe that nobody reads. The file destination still gets every record, and the
// process ends after the 5-second flush limit, within 10 seconds.
func TestProcessShutdownStuckStdout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the log flush limit")
	}
	t.Parallel()
	_, w := fullPipe(t)
	c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file"}, w, nil)

	code, elapsed := c.stop(t, syscall.SIGTERM)
	t.Logf("stuck standard output: process ended in %v", elapsed)
	if code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, c.stderrText())
	}
	if elapsed > shutdownDeadline || elapsed < ulog.FlushTimeout {
		t.Errorf("shutdown took %v; want between %v and %v", elapsed, ulog.FlushTimeout, shutdownDeadline)
	}
	if !strings.Contains(c.stderrText(), "the logs were not fully written") {
		t.Errorf("stderr %q", c.stderrText())
	}
	if out := c.serviceLog(t); !hasRecord(t, out, "stopped") {
		t.Errorf("service.log has no stopped record:\n%s", out)
	}
}

// TestProcessShutdownStuckFile stops the real process while service.log is a named
// pipe without a reader, so that the file destination never manages to write. The
// standard output still gets every record.
func TestProcessShutdownStuckFile(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the log flush limit")
	}
	t.Parallel()
	dataDir := t.TempDir()
	logDir := filepath.Join(dataDir, "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(logDir, "service.log"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file", "UDNS_DATA_DIR": dataDir}, nil, nil)

	code, elapsed := c.stop(t, syscall.SIGTERM)
	t.Logf("stuck file: process ended in %v", elapsed)
	if code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, c.stderrText())
	}
	if elapsed > shutdownDeadline || elapsed < ulog.FlushTimeout {
		t.Errorf("shutdown took %v; want between %v and %v", elapsed, ulog.FlushTimeout, shutdownDeadline)
	}
	if out := c.stdout.String(); !hasRecord(t, out, "stopped") {
		t.Errorf("stdout has no stopped record:\n%s", out)
	}
}

// TestProcessShutdownStuckOutputs reproduces the review of task 005: the standard output
// and the standard error are the same pipe, which nobody reads, as with 2>&1 | ... or a
// stalled journal. No write to the standard error may delay the shutdown: the process
// ends after the 5-second flush limit, within 10 seconds, with exit code 0.
func TestProcessShutdownStuckOutputs(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the log flush limit")
	}
	t.Parallel()
	_, w := fullPipe(t)
	c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file"}, w, w)

	code, elapsed := c.stop(t, syscall.SIGTERM)
	t.Logf("stuck standard output and standard error: process ended in %v with code %d", elapsed, code)
	if code != exitOK {
		t.Errorf("exit code %d", code)
	}
	if elapsed > shutdownDeadline || elapsed < ulog.FlushTimeout {
		t.Errorf("shutdown took %v; want between %v and %v", elapsed, ulog.FlushTimeout, shutdownDeadline)
	}
	if out := c.serviceLog(t); !hasRecord(t, out, "stopped") {
		t.Errorf("service.log has no stopped record:\n%s", out)
	}
}

// stdoutCounters returns the records written, dropped and lost by the stdout
// destination, from /metrics. ok is false when the metrics cannot be read.
func (c *child) stdoutCounters(t *testing.T) (written, dropped, failed int, ok bool) {
	t.Helper()
	code, body, err := httpGet(t, c.url+"/metrics")
	if err != nil || code != 200 {
		return 0, 0, 0, false
	}
	value := func(family string) int {
		prefix := family + `{destination="stdout"} `
		for line := range strings.Lines(body) {
			if v, found := strings.CutPrefix(strings.TrimSpace(line), prefix); found {
				n, err := strconv.Atoi(v)
				if err != nil {
					t.Fatalf("metric line %q: %v", line, err)
				}
				return n
			}
		}
		t.Fatalf("/metrics has no %s:\n%s", prefix, body)
		return 0
	}
	return value("udns_log_destination_written_total"), value("udns_log_destination_dropped_total"),
		value("udns_log_destination_failed_total"), true
}

// TestProcessBrokenPipe reproduces the review of task 005: the reader of the standard
// output reads one line and goes away. The server ignores SIGPIPE (D-0053): the writes
// to the broken pipe fail and are counted, the server goes on, and SIGTERM ends it with
// exit code 0.
func TestProcessBrokenPipe(t *testing.T) {
	for _, tt := range []struct {
		name         string
		sharedStderr bool
	}{{"stdout", false}, {"stdout and stderr", true}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			stderr := (*os.File)(nil)
			if tt.sharedStderr {
				stderr = w
			}
			c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file"}, w, stderr)
			_ = w.Close() // the child has its own copy

			if _, err := bufio.NewReader(r).ReadString('\n'); err != nil {
				t.Fatal(err)
			}
			if err := r.Close(); err != nil { // the reader goes away
				t.Fatal(err)
			}

			// The reload record goes to both destinations. Once the stdout destination
			// has handled as many records as service.log holds, it has tried to write the
			// reload record to the broken pipe.
			if err := c.cmd.Process.Signal(syscall.SIGHUP); err != nil {
				t.Fatal(err)
			}
			// The counters come from the running process, after the write to the broken
			// pipe returned: had SIGPIPE ended the process, the write would never have been
			// counted. No sleep is needed to see that it survived.
			waitFor(t, startTimeout, "a write to the broken standard output", func() bool {
				if c.exited() {
					t.Fatalf("the process ended with a broken standard output: %v", c.waitErr)
				}
				out := c.serviceLog(t)
				written, dropped, failed, ok := c.stdoutCounters(t)
				return ok && hasRecord(t, out, "configuration reloaded") &&
					written+dropped+failed >= len(records(t, out))
			})

			// Nothing goes on writing to the broken output by itself. The pause is a window
			// for a write that must not happen, not a synchronization: a loaded machine can
			// only make it miss a fault, never fail.
			w1, d1, f1, _ := c.stdoutCounters(t)
			time.Sleep(300 * time.Millisecond)
			w2, d2, f2, _ := c.stdoutCounters(t)
			t.Logf("stdout destination: written %d, dropped %d, failed %d", w2, d2, f2)
			if w2+d2+f2 != w1+d1+f1 {
				t.Errorf("the stdout destination handled %d records without new ones", w2+d2+f2-w1-d1-f1)
			}
			if f2 == 0 {
				t.Error("the records lost on the broken pipe are not counted in udns_log_destination_failed_total")
			}

			code, elapsed := c.stop(t, syscall.SIGTERM)
			t.Logf("broken pipe: process ended in %v with code %d", elapsed, code)
			if code != exitOK {
				t.Errorf("exit code %d, stderr %q", code, c.stderrText())
			}
			if elapsed > shutdownDeadline {
				t.Errorf("shutdown took %v, more than %v", elapsed, shutdownDeadline)
			}
			out := c.serviceLog(t)
			for _, msg := range []string{"stopping", "stopped"} {
				if !hasRecord(t, out, msg) {
					t.Errorf("service.log has no %s record:\n%s", msg, out)
				}
			}
			if c.stderrText() != "" {
				t.Errorf("stderr: %q", c.stderrText())
			}
		})
	}
}

// TestProcessStartErrorSlowStderr reproduces the review of task 019 with the real
// process: the standard error is a full pipe whose reader comes back one second after
// serve fails to start, later than stderrWait. The message still gets there, and the
// exit code is the one of the failure.
func TestProcessStartErrorSlowStderr(t *testing.T) {
	for _, tt := range startFailures {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, w := fullPipe(t)
			//nolint:gosec // runs the test binary itself, with fixed arguments
			cmd := exec.CommandContext(t.Context(), os.Args[0], tt.args...)
			cmd.Env = childEnviron(t.TempDir(), strconv.Itoa(freePort(t)), tt.vars)
			cmd.Stderr = w
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			_ = w.Close() // the child has its own copy

			time.Sleep(time.Second) // the reader comes back late
			if err := r.SetReadDeadline(time.Now().Add(stopTimeout)); err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(r) // until the child ends
			if err != nil {
				_ = cmd.Process.Kill()
			}
			waitErr := cmd.Wait()
			if err != nil {
				t.Fatalf("read the standard error: %v", err)
			}
			code := 0
			if exitErr, ok := errors.AsType[*exec.ExitError](waitErr); ok {
				code = exitErr.ExitCode()
			} else if waitErr != nil {
				t.Fatal(waitErr)
			}
			if msg := strings.TrimLeft(string(data), "\x00"); code != tt.code || !strings.Contains(msg, tt.want) {
				t.Errorf("exit code %d, stderr %q", code, msg)
			}
		})
	}
}
