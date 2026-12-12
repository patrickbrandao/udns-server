//go:build linux || darwin

package main

// These tests run the real process: the test binary executes itself as udns-server
// serve (see TestMain), receives real signals and writes to real destinations.

import (
	"errors"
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

// child is a udns-server serve process started by a test.
type child struct {
	cmd     *exec.Cmd
	dataDir string
	url     string
	stdout  *syncBuffer // nil when the standard output is a file given by the test
	stderr  *syncBuffer
}

// startChild starts serve with the given variables, on top of a clean environment
// without UDNS_* variables, and waits until /readyz answers 200. A nil stdout collects
// the standard output in child.stdout.
func startChild(t *testing.T, vars map[string]string, stdout *os.File) *child {
	t.Helper()
	c := &child{dataDir: t.TempDir(), stderr: &syncBuffer{}}
	port := strconv.Itoa(freePort(t))
	c.url = "http://127.0.0.1:" + port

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
	env = append(env, "UDNS_DATA_DIR="+c.dataDir, "UDNS_METRICS_LISTEN=127.0.0.1:"+port, "UDNS_SERVER_NAME=child.test")
	for k, v := range vars {
		env = append(env, k+"="+v) // the last value of a repeated variable wins
		if k == "UDNS_DATA_DIR" {
			c.dataDir = v
		}
	}

	//nolint:gosec // runs the test binary itself, with fixed arguments
	c.cmd = exec.CommandContext(t.Context(), os.Args[0], "serve")
	c.cmd.Env = env
	c.cmd.Stderr = c.stderr
	if stdout != nil {
		c.cmd.Stdout = stdout
	} else {
		c.stdout = &syncBuffer{}
		c.cmd.Stdout = c.stdout
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if c.cmd.ProcessState == nil {
			_ = c.cmd.Process.Kill()
			_ = c.cmd.Wait()
		}
	})

	waitFor(t, startTimeout, "the child to be ready", func() bool {
		code, _, err := httpGet(t, c.url+"/readyz")
		return err == nil && code == 200
	})
	return c
}

// stop sends sig and returns the exit code and how long the process took to end.
func (c *child) stop(t *testing.T, sig os.Signal) (int, time.Duration) {
	t.Helper()
	begin := time.Now()
	if err := c.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	err := c.cmd.Wait()
	elapsed := time.Since(begin)
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, elapsed
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), elapsed
	}
	t.Fatalf("wait: %v", err)
	return -1, elapsed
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
			c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file"}, nil)

			// SIGHUP does not stop the process.
			if err := c.cmd.Process.Signal(syscall.SIGHUP); err != nil {
				t.Fatal(err)
			}
			waitFor(t, startTimeout, "the reload", func() bool {
				return hasRecord(t, c.stdout.String(), "configuration reloaded")
			})

			code, elapsed := c.stop(t, sig)
			t.Logf("%s: process ended in %v", signalName(sig), elapsed)
			if code != exitOK {
				t.Errorf("exit code %d, stderr %q", code, c.stderr.String())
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
			if c.stderr.String() != "" {
				t.Errorf("stderr: %q", c.stderr.String())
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
	c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file"}, w)

	code, elapsed := c.stop(t, syscall.SIGTERM)
	t.Logf("stuck standard output: process ended in %v", elapsed)
	if code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, c.stderr.String())
	}
	if elapsed > shutdownDeadline || elapsed < ulog.FlushTimeout {
		t.Errorf("shutdown took %v; want between %v and %v", elapsed, ulog.FlushTimeout, shutdownDeadline)
	}
	if !strings.Contains(c.stderr.String(), "the logs were not fully written") {
		t.Errorf("stderr %q", c.stderr.String())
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
	c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file", "UDNS_DATA_DIR": dataDir}, nil)

	code, elapsed := c.stop(t, syscall.SIGTERM)
	t.Logf("stuck file: process ended in %v", elapsed)
	if code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, c.stderr.String())
	}
	if elapsed > shutdownDeadline || elapsed < ulog.FlushTimeout {
		t.Errorf("shutdown took %v; want between %v and %v", elapsed, ulog.FlushTimeout, shutdownDeadline)
	}
	if out := c.stdout.String(); !hasRecord(t, out, "stopped") {
		t.Errorf("stdout has no stopped record:\n%s", out)
	}
}
