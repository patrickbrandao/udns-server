//go:build linux || darwin

package main

// These tests run the real process: the test binary executes itself as udns-server
// serve (see TestMain), receives real signals and writes to real destinations.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// childEnv makes the test binary run main() instead of the tests. The name does not
// start with UDNS_, which the configuration would refuse as unknown.
const childEnv = "GO_TEST_UDNS_SERVER_MAIN"

// childMarkerEnv names, in a child, the file that it takes for the marker of the Docker
// image, instead of imageMarkerPath. Only a child that does not run main() gets it.
const childMarkerEnv = "GO_TEST_UDNS_SERVER_MARKER"

// childSubscribedEnv names a file that a child creates once it has subscribed to
// SIGHUP, so that a test sends SIGHUP only then: before it, SIGHUP ends any process
// (docs/cli.md).
const childSubscribedEnv = "GO_TEST_UDNS_SERVER_SUBSCRIBED"

// childStderrWaitEnv sets, in a child, how long serve waits for its messages on the
// standard error after a start, such as the report of the records lost, instead of
// stderrWait: a test whose standard error never blocks then waits for the message, not
// for a time that a loaded machine may exceed.
const childStderrWaitEnv = "GO_TEST_UDNS_SERVER_STDERR_WAIT"

// childLoadsEnv, set to 1, makes a child write childLoaded to its standard error each
// time it has read the configuration, so that a test knows that a SIGHUP was taken and
// read even when the reload leaves no record, such as with the log level at error (task
// 053).
const childLoadsEnv = "GO_TEST_UDNS_SERVER_LOADS"

// childReadyEnv names a file that a child writes once it is ready, with childReadyLine.
// The file belongs to that child alone, so it tells that the child itself is ready, which
// an answer of /readyz does not: another server may hold the port (task 062). Only a child
// that does not run main() gets it: see tryStartChild.
const childReadyEnv = "GO_TEST_UDNS_SERVER_READY"

// childReadyLine returns the content of the file of childReadyEnv: the process that wrote
// it and the address of its metrics endpoint.
func childReadyLine(pid int, addr string) string { return strconv.Itoa(pid) + " " + addr + "\n" }

// childLoaded is the line of childLoadsEnv.
const childLoaded = "test child: configuration read\n"

// shutdownDeadline is the limit of specs/016 for the shutdown.
const shutdownDeadline = 10 * time.Second

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "1" {
		subscribed, wait, loads := os.Getenv(childSubscribedEnv), os.Getenv(childStderrWaitEnv), os.Getenv(childLoadsEnv)
		ready, marker := os.Getenv(childReadyEnv), os.Getenv(childMarkerEnv)
		if subscribed == "" && wait == "" && loads == "" && ready == "" && marker == "" {
			main()
			return
		}
		sys := childSystem(subscribed, wait, loads == "1", ready)
		if marker != "" {
			sys.imageMarker = marker
		}
		os.Exit(runSystem(sys, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// childSystem returns the system of a child with the changes that its environment
// asks for: see childSubscribedEnv, childStderrWaitEnv, childLoadsEnv and childReadyEnv.
func childSystem(subscribed, wait string, loads bool, ready string) *system {
	sys := newSystem(os.Stdout, os.Stderr)
	if ready != "" {
		sys.started = func(addr string) {
			//nolint:gosec // G703: a file in a temporary folder, named by the test that started this child
			if err := os.WriteFile(ready, []byte(childReadyLine(os.Getpid(), addr)), 0o600); err != nil {
				os.Exit(99)
			}
		}
	}
	if wait != "" {
		d, err := time.ParseDuration(wait)
		if err != nil {
			os.Exit(99)
		}
		sys.stderrWait = d
	}
	if subscribed != "" {
		notify := sys.notify
		sys.notify = func(c chan<- os.Signal, sig ...os.Signal) {
			notify(c, sig...)
			if slices.Contains(sig, os.Signal(syscall.SIGHUP)) {
				//nolint:gosec // G703: a file in a temporary folder, named by the test that started this child
				if err := os.WriteFile(subscribed, nil, 0o600); err != nil {
					os.Exit(99)
				}
			}
		}
	}
	if loads {
		load := sys.load
		sys.load = func(opts config.Options) (*config.Config, error) {
			cfg, err := load(opts)
			sys.stderrMu.Lock()
			defer sys.stderrMu.Unlock()
			if _, werr := io.WriteString(sys.stderr, childLoaded); werr != nil {
				os.Exit(99)
			}
			return cfg, err
		}
	}
	return sys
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
func childEnviron(t *testing.T, dataDir, port string, vars map[string]string) []string {
	t.Helper()
	// The race detector sleeps for a second at exit by default; the shutdown measured
	// here is the server's own.
	gorace := "atexit_sleep_ms=0"
	env := []string{childEnv + "=1"}
	for _, kv := range os.Environ() {
		switch {
		case strings.HasPrefix(kv, "GORACE="):
			gorace = strings.TrimPrefix(kv, "GORACE=") + " " + gorace
		case strings.HasPrefix(kv, "GOCOVERDIR="):
			// Replaced by childCoverDir.
		case !strings.HasPrefix(kv, "UDNS_") && !strings.HasPrefix(kv, childEnv+"="):
			env = append(env, kv)
		}
	}
	if dir := childCoverDir(t); dir != "" {
		env = append(env, "GOCOVERDIR="+dir)
	}
	env = append(env, "GORACE="+gorace)
	// The DNS service is off unless vars turn it on: its default port may be taken, or only
	// for the superuser.
	env = append(env, "UDNS_DATA_DIR="+dataDir, "UDNS_METRICS_LISTEN=127.0.0.1:"+port, "UDNS_SERVER_NAME=child.test",
		"UDNS_DNS_LISTEN=", "UDNS_HTTP_LISTEN=", "UDNS_SYNC_NEW_GROUP=true")
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	return env
}

// startChild starts serve with the given variables, on top of a clean environment
// without UDNS_* variables, and waits until the child is ready and its /readyz answers
// 200. A nil stdout or stderr is collected in child.stdout or child.stderr. When the port
// chosen by freePort was taken in the meantime, even by another udns-server, it starts
// another child on another port.
//
// The child runs main(), as the real process does, unless vars ask for a change of its
// system (childSystem). The log of a child that runs main() must have the level info, or
// debug, and go to the collected standard output or to service.log, where its started record
// tells that it is ready (task 064).
func startChild(t *testing.T, vars map[string]string, stdout, stderr *os.File) *child {
	t.Helper()
	return startChildOn(t, freePort, vars, stdout, stderr)
}

// startChildOn is startChild with the function that chooses the port of each attempt.
func startChildOn(t *testing.T, choosePort func(*testing.T) int, vars map[string]string, stdout, stderr *os.File) *child {
	t.Helper()
	for attempt := 1; ; attempt++ {
		c, ok := tryStartChild(t, choosePort(t), vars, stdout, stderr)
		if ok {
			return c
		}
		if attempt == portAttempts || !c.portTaken(t) {
			t.Fatalf("the child ended before being ready: %v; stderr %q", c.waitErr, c.stderrText())
		}
		t.Logf("port taken, trying another one: %v", c.waitErr)
	}
}

// portTaken reports whether an ended child could not listen on its metrics port
// because it was in use, from its standard error or its service log. service.log is
// read only when it is a regular file: a test may put a FIFO there, whose open would
// wait for ever for a writer (task 051); serve also says why it failed on the standard
// error.
func (c *child) portTaken(t *testing.T) bool {
	t.Helper()
	out := c.stderrText()
	for _, log := range c.logs() {
		out += log
	}
	return portTaken(out)
}

// logs returns what the child logged so far to a collected standard output and to a
// service.log that is a regular file: see portTaken.
func (c *child) logs() []string {
	var list []string
	if c.stdout != nil {
		list = append(list, c.stdout.String())
	}
	path := filepath.Join(c.dataDir, "logs", "service.log")
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		if data, err := os.ReadFile(path); err == nil {
			list = append(list, string(data))
		}
	}
	return list
}

// loggedStarted reports whether the child itself, and not another process, logged that it
// is ready on addr. A last line still being written is left out.
func (c *child) loggedStarted(t *testing.T, addr string) bool {
	t.Helper()
	for _, log := range c.logs() {
		for _, r := range records(t, log[:strings.LastIndexByte(log, '\n')+1]) {
			if r["msg"] == "started" && r["pid"] == float64(c.cmd.Process.Pid) && r["metrics"] == addr {
				return true
			}
		}
	}
	return false
}

// tryStartChild starts one child on port, as startChild does. ok is false when the child
// ended before being ready.
func tryStartChild(t *testing.T, port int, vars map[string]string, stdout, stderr *os.File) (c *child, ok bool) {
	t.Helper()
	c = &child{dataDir: t.TempDir(), done: make(chan struct{})}
	addr := "127.0.0.1:" + strconv.Itoa(port)
	c.url = "http://" + addr
	env := childEnviron(t, c.dataDir, strconv.Itoa(port), vars)
	// A child whose system the test changes cannot run main(), and writes a file once it is
	// ready. Any other child runs main(), which has no hook for that file, and tells it by its
	// started record (task 064).
	ready := ""
	if vars[childSubscribedEnv] != "" || vars[childStderrWaitEnv] != "" || vars[childLoadsEnv] != "" {
		ready = filepath.Join(t.TempDir(), "ready")
		env = append(env, childReadyEnv+"="+ready)
	}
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

	// The port may belong to another server, whose /readyz answers 200 too: a signal sent
	// then found the child before it handled signals, which ended it at once (task 062). So
	// the child itself says first that it is ready, which it is once it handles signals and
	// holds the port; only then is the port asked.
	isReady := func() bool { return c.loggedStarted(t, addr) }
	if ready != "" {
		want := childReadyLine(c.cmd.Process.Pid, addr)
		isReady = func() bool {
			data, err := os.ReadFile(ready)
			return err == nil && string(data) == want
		}
	}
	waitFor(t, startTimeout, "the child to be ready", func() bool {
		if c.exited() {
			return true
		}
		if !isReady() {
			return false
		}
		code, _, err := httpGet(t, c.url+"/readyz")
		return err == nil && code == 200
	})
	return c, !c.exited()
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
		return exitErr.ExitCode() // -1 when a signal ended it, which waitErr names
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

// TestStartChildForeignServer reproduces the review of task 061: the port chosen for a
// child belongs to another server, which answers 200 to /readyz as the child would. That
// answer is not taken for the one of the child, which is started again on another port,
// and gets SIGTERM only once it handles it. Both ways of a child to tell that it is ready
// are checked (task 064).
func TestStartChildForeignServer(t *testing.T) {
	for _, tt := range []struct {
		name string
		vars map[string]string
	}{
		{"started record", map[string]string{"UDNS_LOG_SERVICE": "stdout"}},
		{"ready file", map[string]string{"UDNS_LOG_SERVICE": "stdout", childStderrWaitEnv: "8s"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var asked atomic.Int32
			foreign := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
			defer foreign.Close()
			taken, ok := foreign.Listener.Addr().(*net.TCPAddr)
			if !ok {
				t.Fatalf("address of the other server: %v", foreign.Listener.Addr())
			}
			ports := 0
			c := startChildOn(t, func(t *testing.T) int {
				t.Helper()
				if ports++; ports == 1 {
					return taken.Port
				}
				return freePort(t)
			}, tt.vars, nil, nil)
			if c.url == foreign.URL || ports < 2 || asked.Load() != 0 {
				t.Errorf("the child is at %s after %d ports, and the other server, at %s, was asked %d times", c.url, ports,
					foreign.URL, asked.Load())
			}
			if code, _ := c.stop(t, syscall.SIGTERM); code != exitOK {
				t.Errorf("exit code %d (%v), stderr %q", code, c.waitErr, c.stderrText())
			}
			out := c.stdout.String()
			if r := record(t, out, "started"); r == nil || r["pid"] != float64(c.cmd.Process.Pid) || !hasRecord(t, out, "stopped") {
				t.Errorf("want the started record of process %d and a stopped record:\n%s", c.cmd.Process.Pid, out)
			}
		})
	}
}

// TestProcessVersion runs a command that ends with success through main(), as the real
// process does: the exit code is 0, the text goes to the standard output and nothing to the
// standard error (task 064).
func TestProcessVersion(t *testing.T) {
	t.Parallel()
	var stdout, stderr, want bytes.Buffer
	//nolint:gosec // runs the test binary itself, with fixed arguments
	cmd := exec.CommandContext(t.Context(), os.Args[0], "version")
	cmd.Env = childEnviron(t, t.TempDir(), "2055", nil)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if code := exitCodeOf(t, waitCmd(t, cmd)); code != exitOK {
		t.Errorf("exit code %d, want %d", code, exitOK)
	}
	// The child is the same binary, with the same version.
	if err := writeVersion(&want, currentVersion(), false); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != want.String() || stderr.Len() != 0 {
		t.Errorf("stdout %q, want %q; stderr %q, want none", stdout.String(), want.String(), stderr.String())
	}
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
// blocks until somebody reads r, which nobody does. The pipe is full when the system
// refuses a write of a single byte. It was taken as full when a write reached a deadline
// of 20 ms, which on a loaded machine passed before the first write was tried: the pipe
// was then empty, and the child that wrote to it never got stuck (task 061).
func fullPipe(t *testing.T) (r, w *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	// Only a pipe in non-blocking mode refuses a write; only such a file has deadlines.
	if err := w.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("the pipe is not in non-blocking mode: %v", err)
	}
	raw, err := w.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 4096)
	for len(chunk) > 0 {
		var werr error
		// The function returns true in every case: the write is tried once, without waiting.
		if err := raw.Write(func(fd uintptr) bool {
			_, werr = syscall.Write(int(fd), chunk)
			return true
		}); err != nil {
			t.Fatal(err)
		}
		switch {
		case werr == nil, errors.Is(werr, syscall.EINTR):
		case errors.Is(werr, syscall.EAGAIN):
			chunk = chunk[:len(chunk)/2] // no room for this size; a smaller one may still fit
		default:
			t.Fatal(werr)
		}
	}
	return r, w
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
	if elapsed > shutdownDeadline || elapsed < flushLimit {
		t.Errorf("shutdown took %v; want between %v and %v", elapsed, flushLimit, shutdownDeadline)
	}
	// The report of the records lost waits only stderrWait for the standard error, so
	// it is not checked here, where a loaded machine could delay it: TestServeStuckStdout
	// checks it without depending on time.
	if out := c.serviceLog(t); !hasRecord(t, out, "stopped") {
		t.Errorf("service.log has no stopped record:\n%s", out)
	}
}

// TestProcessShutdownStuckFile stops the real process while service.log is a named
// pipe without a reader, so that the file destination never manages to write. The
// standard output still gets every record, and the standard error tells that the flush
// limit of 5 seconds passed and how many records the file destination lost: all of them.
//
// The pipe can be written but not read, so that no other process becomes its reader: one
// that searched the folder of the temporary files, such as grep -r --include='*.log',
// opened it, the file destination wrote every record and the shutdown ended at once (task
// 061).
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
	fifo := filepath.Join(logDir, "service.log")
	if err := syscall.Mkfifo(fifo, 0o200); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	// Root ignores the permissions: run as root, the test still depends on nobody reading.
	switch fd, err := syscall.Open(fifo, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0); {
	case err == nil:
		_ = syscall.Close(fd)
		if os.Geteuid() != 0 {
			t.Fatal("another process of this user can read the FIFO, which lets the file destination write")
		}
	case !errors.Is(err, os.ErrPermission):
		t.Fatal(err)
	}
	// The report of the records lost waits for the standard error, which never blocks here,
	// instead of stderrWait.
	c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file", "UDNS_DATA_DIR": dataDir,
		childStderrWaitEnv: "8s"}, nil, nil)
	// The test holds only while nobody opens the FIFO to read it: a reader would let the
	// file destination write, and the shutdown would end at once. The counters of the
	// file destination before the signal tell whether it wrote anything (task 051).
	written, dropped, failed, ok := c.counters(t, "file")

	code, elapsed := c.stop(t, syscall.SIGTERM)
	t.Logf("stuck file: process ended in %v", elapsed)
	if code != exitOK || elapsed > shutdownDeadline || elapsed < flushLimit {
		// Everything that tells why, so that a failure can be diagnosed (tasks 051 and
		// 053): a reader of the FIFO that came before SIGTERM shows in the counters read
		// then; one that came after it, in a quick end without the flush limit and without
		// records lost by the file destination; a child ended by a signal, in its wait
		// status. The counters cannot be read at the end, when the process is gone: the
		// report of the records lost, written by the shutdown, stands for them.
		stderr := c.stderrText()
		lost := regexp.MustCompile(`log records lost: destination file: [^\n]*`).FindString(stderr)
		if lost == "" {
			lost = "none reported by the file destination"
		}
		signaled := false
		var exitErr *exec.ExitError
		if errors.As(c.waitErr, &exitErr) {
			if ws, isWS := exitErr.Sys().(syscall.WaitStatus); isWS {
				signaled = ws.Signaled()
			}
		}
		t.Errorf("process ended in %v with exit code %d (%v, ended by a signal: %v); want 0, between %v and %v; file "+
			"destination before SIGTERM: written %d, dropped %d, failed %d (read: %v); at the end: counters "+
			"unreadable, the process has ended; %s; flush limit reported: %v; stderr (%d bytes) %q; stdout (%d "+
			"bytes):\n%s", elapsed, code, c.waitErr, signaled, flushLimit, shutdownDeadline, written, dropped,
			failed, ok, lost, strings.Contains(stderr, "the logs were not fully written"), len(stderr), stderr,
			len(c.stdout.String()), c.stdout.String())
	}
	out := c.stdout.String()
	if !hasRecord(t, out, "stopped") {
		t.Errorf("stdout has no stopped record:\n%s", out)
	}
	// Both destinations got the same records. The open of the FIFO never returned, so none
	// was written or failed: the shutdown counted every one as dropped when it gave up.
	want := fmt.Sprintf("udns-server serve: the logs were not fully written within %v (context deadline exceeded)\n"+
		"udns-server serve: log records lost: destination file: %d dropped, 0 failed\n", flushLimit, len(records(t, out)))
	if got := c.stderrText(); got != want {
		t.Errorf("stderr %q, want %q", got, want)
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
	if elapsed > shutdownDeadline || elapsed < flushLimit {
		t.Errorf("shutdown took %v; want between %v and %v", elapsed, flushLimit, shutdownDeadline)
	}
	if out := c.serviceLog(t); !hasRecord(t, out, "stopped") {
		t.Errorf("service.log has no stopped record:\n%s", out)
	}
}

// stdoutCounters returns the records written, dropped and lost by the stdout
// destination, from /metrics. ok is false when the metrics cannot be read.
func (c *child) stdoutCounters(t *testing.T) (written, dropped, failed int, ok bool) {
	t.Helper()
	return c.counters(t, "stdout")
}

// mustStdoutCounters returns the counters of stdoutCounters, and fails the test when
// the metrics cannot be read.
func (c *child) mustStdoutCounters(t *testing.T) (written, dropped, failed int) {
	t.Helper()
	written, dropped, failed, ok := c.stdoutCounters(t)
	if !ok {
		t.Fatal("cannot read /metrics of the running child")
	}
	return written, dropped, failed
}

// counters returns the records written, dropped and failed by a destination, from
// /metrics. ok is false when the metrics cannot be read.
func (c *child) counters(t *testing.T, destination string) (written, dropped, failed int, ok bool) {
	t.Helper()
	code, body, err := httpGet(t, c.url+"/metrics")
	if err != nil || code != 200 {
		return 0, 0, 0, false
	}
	value := func(family string) int {
		prefix := family + `{destination="` + destination + `"} `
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
			// The report of the records lost waits for the standard error, which never
			// blocks here, instead of stderrWait (task 035).
			c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "stdout,file", childStderrWaitEnv: "8s"}, w, stderr)
			_ = w.Close() // the child has its own copy

			// The child logged started before it was ready: the line is there, or comes at
			// once. The deadline fails a defect instead of holding the test (task 051).
			if err := r.SetReadDeadline(time.Now().Add(stopTimeout)); err != nil {
				t.Fatal(err)
			}
			if _, err := bufio.NewReader(r).ReadString('\n'); err != nil {
				t.Fatalf("read a line of the standard output: %v", err)
			}
			if err := r.Close(); err != nil { // the reader goes away
				t.Fatal(err)
			}

			// Each SIGHUP logs a reload record, which goes to both destinations. Once the
			// stdout destination has handled as many records as service.log holds, it has
			// tried to write the last reload record to the broken pipe. That write fails, and
			// is counted as failed, as soon as no process holds the read end of the pipe. A
			// child that another test is starting at that moment may still hold a copy of it,
			// between its fork and its exec, which closes it: the write then fills the buffer
			// of the pipe, and is written. So a new SIGHUP is sent each time the previous
			// reload record was handled without a failure, until one is counted (task 043:
			// with a single SIGHUP, the test failed now and then on a loaded machine).
			//
			// The counters come from the running process, after the write to the broken
			// pipe returned: had SIGPIPE ended the process, the write would never have been
			// counted. No sleep is needed to see that it survived.
			reloads := 0
			waitFor(t, startTimeout, "a failed write to the broken standard output", func() bool {
				if c.exited() {
					t.Fatalf("the process ended with a broken standard output: %v", c.waitErr)
				}
				out := c.serviceLog(t)
				written, dropped, failed, ok := c.stdoutCounters(t)
				if !ok || strings.Count(out, `"msg":"configuration reloaded"`) < reloads ||
					written+dropped+failed < len(records(t, out)) {
					return false // the last reload record is not handled yet
				}
				if failed > 0 && reloads > 0 {
					return true
				}
				if err := c.cmd.Process.Signal(syscall.SIGHUP); err != nil {
					t.Fatal(err)
				}
				reloads++
				return false
			})
			t.Logf("%d SIGHUP until a failed write was counted", reloads)

			// Nothing goes on writing to the broken output by itself. The pause is a window
			// for a write that must not happen, not a synchronization: a loaded machine can
			// only make it miss a fault, never fail.
			w1, d1, f1 := c.mustStdoutCounters(t)
			time.Sleep(300 * time.Millisecond)
			w2, d2, f2 := c.mustStdoutCounters(t)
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
			// The records lost on the broken standard output are reported at the end, on the
			// standard error when it still works (task 029).
			if tt.sharedStderr {
				return
			}
			m := lostStdoutReport.FindStringSubmatch(c.stderrText())
			if m == nil {
				t.Fatalf("stderr %q, want only the report of the records lost on the standard output", c.stderrText())
			}
			if failed, err := strconv.Atoi(m[2]); err != nil || failed < f2 {
				t.Errorf("report of %s failed records, after %d counted while running: %q", m[2], f2, c.stderrText())
			}
		})
	}
}

// lostStdoutReport is the report of the records lost by the standard output alone.
var lostStdoutReport = regexp.MustCompile(`^udns-server serve: log records lost: destination stdout: (\d+) dropped, (\d+) failed\n$`)

// TestProcessStartErrorSlowStderr reproduces the review of task 019 with the real
// process: the standard error is a full pipe whose reader comes back one second after
// serve fails to start, later than stderrWait. The message still gets there, and the
// exit code is the one of the failure.
func TestProcessStartErrorSlowStderr(t *testing.T) {
	for _, tt := range startFailures {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, w := fullPipe(t)
			cmd, spawned := startFailingChild(t, tt.args, tt.vars, w, nil)

			time.Sleep(time.Second) // the reader comes back late
			data, code, back := readUntilExit(t, cmd, r)
			if code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			msg := strings.TrimLeft(string(data), "\x00")
			if !strings.Contains(msg, tt.want) {
				// The child started to write at the earliest when it was spawned, and waits
				// startErrorWait from then: a reader back within that time gets the message,
				// however slow the machine. A reader back later says nothing.
				if back.Sub(spawned) < startErrorWait {
					t.Errorf("reader back after %v: stderr %q", back.Sub(spawned), msg)
				} else {
					t.Logf("reader back after %v, too late to check the message", back.Sub(spawned))
				}
			}
		})
	}
}

// startFailingChild starts a child that is expected to end by itself, with the
// standard error stderr and the given standard output (nil discards it). It returns the
// time just before the start.
func startFailingChild(t *testing.T, args []string, vars map[string]string, stderr, stdout *os.File) (*exec.Cmd, time.Time) {
	t.Helper()
	//nolint:gosec // runs the test binary itself, with fixed arguments
	cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
	cmd.Env = childEnviron(t, t.TempDir(), strconv.Itoa(freePort(t)), vars)
	cmd.Stderr = stderr
	if stdout != nil {
		cmd.Stdout = stdout
	}
	spawned := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = stderr.Close() // the child has its own copy
	return cmd, spawned
}

// readUntilExit reads r until the child cmd ends, and returns what was read, the exit
// code and when the reading started. A child ended by a signal fails the test.
func readUntilExit(t *testing.T, cmd *exec.Cmd, r *os.File) (data []byte, code int, back time.Time) {
	t.Helper()
	back = time.Now()
	if err := r.SetReadDeadline(back.Add(stopTimeout)); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(r) // until the child ends
	if err != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := waitCmd(t, cmd)
	if err != nil {
		t.Fatalf("read the standard error: %v", err)
	}
	return data, exitCodeOf(t, waitErr), back
}

// exitCodeOf returns the exit code of an ended child, and fails the test when a signal
// ended it.
func exitCodeOf(t *testing.T, waitErr error) int {
	t.Helper()
	if waitErr == nil {
		return 0
	}
	exitErr, ok := errors.AsType[*exec.ExitError](waitErr)
	if !ok {
		t.Fatal(waitErr)
	}
	if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		t.Fatalf("the child was ended by %v", status.Signal())
	}
	return exitErr.ExitCode()
}

// waitCmd waits for the child cmd, which a test expects to end by itself, and returns
// the error of Wait. A child still running after stopTimeout is killed, and the test
// fails (task 051).
func waitCmd(t *testing.T, cmd *exec.Cmd) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(stopTimeout):
	}
	_ = cmd.Process.Kill()
	t.Fatalf("the process %q was still running after %v: %v", cmd.Args[1:], stopTimeout, <-done)
	return nil
}

// TestProcessStartErrorSIGHUP reproduces the review of task 025 with the real process:
// a SIGHUP while serve waited for the message of a failed start ended the process by the
// signal, without the message. serve handles SIGHUP once it has subscribed, its first
// step (specs/016), and there it changes nothing: the wait goes on, the message gets to
// a reader that comes back, and the exit code is the one of the failure. The child says
// when it has subscribed, and only then gets SIGHUP (task 035).
func TestProcessStartErrorSIGHUP(t *testing.T) {
	for _, tt := range startFailures {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, w := fullPipe(t)
			marker := filepath.Join(t.TempDir(), "marker")
			vars := map[string]string{childSubscribedEnv: marker}
			for k, v := range tt.vars {
				vars[k] = v
			}
			cmd, spawned := startFailingChild(t, tt.args, vars, w, nil)
			waitFor(t, startTimeout, "the child to subscribe to SIGHUP", func() bool {
				_, err := os.Stat(marker)
				return err == nil
			})
			for range 3 {
				if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
					break // the child has ended, which the wait below checks
				}
				time.Sleep(50 * time.Millisecond)
			}

			data, code, back := readUntilExit(t, cmd, r) // fails if SIGHUP ended the child
			if code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			if msg := strings.TrimLeft(string(data), "\x00"); !strings.Contains(msg, tt.want) {
				// As in TestProcessStartErrorSlowStderr: only a reader back within
				// startErrorWait of the start must get the message.
				if back.Sub(spawned) < startErrorWait {
					t.Errorf("reader back after %v: stderr %q", back.Sub(spawned), msg)
				} else {
					t.Logf("reader back after %v, too late to check the message", back.Sub(spawned))
				}
			}
		})
	}
}

// TestProcessBrokenMarker reproduces the review of task 025: with a broken marker of the
// image and a standard error whose reader went away, the message ended the process by
// SIGPIPE. Every command ends with exit code 1 instead. The other commands still end by
// SIGPIPE on a broken output, as command line tools do.
func TestProcessBrokenMarker(t *testing.T) {
	marker := markerFile(t, "bad\n")
	for _, args := range [][]string{{"version"}, {"serve"}, {"config", "check"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			_ = r.Close() // the reader went away
			cmd, _ := startFailingChild(t, args, map[string]string{childMarkerEnv: marker}, w, nil)
			if code := exitCodeOf(t, waitCmd(t, cmd)); code != exitFailure {
				t.Errorf("exit code %d, want %d", code, exitFailure)
			}
		})
	}

	t.Run("message", func(t *testing.T) {
		t.Parallel()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		cmd, _ := startFailingChild(t, []string{"version"}, map[string]string{childMarkerEnv: marker}, w, nil)
		data, code, _ := readUntilExit(t, cmd, r)
		if code != exitFailure || !strings.Contains(string(data), "udns-server: cannot tell whether this is the Docker image: "+marker) {
			t.Errorf("exit code %d, stderr %q", code, data)
		}
	})

	t.Run("broken output of another command", func(t *testing.T) {
		t.Parallel()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Close() // as in "udns-server version | true"
		stderr := &syncBuffer{}
		//nolint:gosec // runs the test binary itself, with fixed arguments
		cmd := exec.CommandContext(t.Context(), os.Args[0], "version")
		cmd.Env = childEnviron(t, t.TempDir(), "2055", nil)
		cmd.Stdout = w
		cmd.Stderr = stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		waitErr := waitCmd(t, cmd)
		exitErr, ok := errors.AsType[*exec.ExitError](waitErr)
		if !ok {
			t.Fatalf("wait: %v, stderr %q", waitErr, stderr.String())
		}
		if status, ok := exitErr.Sys().(syscall.WaitStatus); !ok || !status.Signaled() || status.Signal() != syscall.SIGPIPE {
			t.Errorf("version on a broken standard output: %v, want SIGPIPE; stderr %q", waitErr, stderr.String())
		}
	})
}

// TestProcessHelpStuckStdout reproduces the review of task 035 with the real process:
// serve -h with a full pipe as its standard output went on 15 seconds after SIGTERM,
// which serve had captured. It now ends with exit code 0. The commands that do not
// start a server do not capture the signal, which ends them as it ends any process.
func TestProcessHelpStuckStdout(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		args    []string
		capture bool
	}{
		{[]string{"serve", "-h"}, true},
		{[]string{"serve", "--help"}, true},
		{[]string{"version"}, false},
		{[]string{"config", "check"}, false},
		{[]string{"help"}, false},
	} {
		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
			t.Run(strings.Join(tt.args, " ")+" "+signalName(sig), func(t *testing.T) {
				t.Parallel()
				_, w := fullPipe(t)
				vars := map[string]string{childStderrWaitEnv: "1ms"}
				marker := ""
				if tt.capture {
					marker = filepath.Join(t.TempDir(), "marker")
					vars[childSubscribedEnv] = marker
				}
				r, stderr, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = r.Close() })
				cmd, _ := startFailingChild(t, tt.args, vars, stderr, w)
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				if tt.capture {
					waitFor(t, startTimeout, "the child to subscribe to the signals", func() bool {
						_, err := os.Stat(marker)
						return err == nil
					})
				}
				if err := cmd.Process.Signal(sig); err != nil {
					t.Fatal(err)
				}
				// The process ends at once: endLimit, shorter than stopTimeout, fails a defect
				// within seconds (task 047).
				var waitErr error
				select {
				case waitErr = <-done:
				case <-time.After(endLimit):
					_ = cmd.Process.Kill()
					t.Fatalf("the process was still running %v after %s: %v", endLimit, signalName(sig), <-done)
				}
				if tt.capture {
					if code := exitCodeOf(t, waitErr); code != exitOK {
						t.Errorf("exit code %d", code)
					}
					return
				}
				exitErr, ok := errors.AsType[*exec.ExitError](waitErr)
				if !ok {
					t.Fatalf("wait: %v", waitErr)
				}
				if status, ok := exitErr.Sys().(syscall.WaitStatus); !ok || !status.Signaled() || status.Signal() != sig {
					t.Errorf("%v, want the default effect of %s", waitErr, signalName(sig))
				}
			})
		}
	}
}

// TestProcessSecondSignal reproduces the review of task 035 with the real process: a
// second SIGTERM or SIGINT a few milliseconds after the first one ended the process by
// the signal, after the stopped record, because the end of the subscription gave the
// signal back its default effect before the process ended. The signals stay captured
// until the end: here they keep coming until the process has ended, and the exit code
// is still 0.
func TestProcessSecondSignal(t *testing.T) {
	for _, first := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(signalName(first), func(t *testing.T) {
			t.Parallel()
			c := startChild(t, map[string]string{"UDNS_LOG_SERVICE": "file"}, nil, nil)
			if err := c.cmd.Process.Signal(first); err != nil {
				t.Fatal(err)
			}
			sent := 0
			deadline := time.Now().Add(stopTimeout)
			for !c.exited() && time.Now().Before(deadline) {
				for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
					if c.cmd.Process.Signal(sig) == nil {
						sent++
					}
				}
			}
			if !c.exited() {
				_ = c.cmd.Process.Kill()
				<-c.done
				t.Fatalf("the process was still running %v after %s", stopTimeout, signalName(first))
			}
			t.Logf("%d signals sent after %s", sent, signalName(first))
			if code := exitCodeOf(t, c.waitErr); code != exitOK {
				t.Errorf("exit code %d, stderr %q", code, c.stderrText())
			}
			if out := c.serviceLog(t); !hasRecord(t, out, "stopped") {
				t.Errorf("service.log has no stopped record:\n%s", out)
			}
		})
	}
}

// TestProcessReloadRecord checks with the real process that a reload leaves one
// configuration reloaded record, at the level info, with the new level, when the old
// level or the new one lets info through, even when the new level filters info; and no
// record when both are above info (task 053). That absence is proved by a later mark:
// once the child has read the configuration of the first SIGHUP, a second SIGHUP brings
// the level down to info, and leaves the only record.
func TestProcessReloadRecord(t *testing.T) {
	for _, tt := range []struct{ from, to string }{
		{"info", "warn"}, {"info", "error"}, {"warn", "info"}, {"error", "debug"}, {"error", "error"},
	} {
		t.Run(tt.from+" to "+tt.to, func(t *testing.T) {
			t.Parallel()
			file := filepath.Join(t.TempDir(), "config.yaml")
			writeFile(t, file, "log:\n  level: "+tt.from+"\n  service: [stdout]\n")
			c := startChild(t, map[string]string{"UDNS_CONFIG": file, childLoadsEnv: "1"}, nil, nil)
			reload := func(level string) {
				t.Helper()
				writeFile(t, file, "log:\n  level: "+level+"\n  service: [stdout]\n")
				loads := strings.Count(c.stderrText(), childLoaded)
				if err := c.cmd.Process.Signal(syscall.SIGHUP); err != nil {
					t.Fatal(err)
				}
				// Read once more: the next SIGHUP cannot merge into this one.
				waitFor(t, startTimeout, "the configuration to be read again", func() bool {
					return strings.Count(c.stderrText(), childLoaded) > loads
				})
			}
			reload(tt.to)
			want := tt.to
			if logLevel(config.LogLevel(tt.from)) > ulog.LevelInfo && logLevel(config.LogLevel(tt.to)) > ulog.LevelInfo {
				want = "info"
				reload(want)
			}
			waitRecord(t, c.stdout.String, "configuration reloaded")
			if code, _ := c.stop(t, syscall.SIGTERM); code != exitOK {
				t.Errorf("exit code %d (%v), stderr %q", code, c.waitErr, c.stderrText())
			}
			var got []map[string]any
			for _, r := range records(t, c.stdout.String()) {
				if r["msg"] == "configuration reloaded" {
					got = append(got, r)
				}
			}
			if len(got) != 1 || got[0]["log_level"] != want || got[0]["level"] != "info" {
				t.Errorf("reload records %v, want one, at the level info, with log_level %s; stdout:\n%s", got, want,
					c.stdout.String())
			}
		})
	}
}

// TestPortTakenFIFO reproduces the review of task 047: when the port of a child was
// taken, portTaken read service.log, which TestProcessShutdownStuckFile makes a FIFO
// without a writer, and the open waited for ever. A FIFO is not read; the standard
// error still tells that the port was taken, and startChild tries another one (task
// 051).
func TestPortTakenFIFO(t *testing.T) {
	const taken = "udns-server serve: cannot start the metrics endpoint: listen tcp 127.0.0.1:2055: bind: address already in use\n"
	dataDir := t.TempDir()
	logDir := filepath.Join(dataDir, "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(logDir, "service.log"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		stderr string
		want   bool
	}{{taken, true}, {"udns-server serve: invalid configuration\n", false}} {
		c := &child{dataDir: dataDir, stderr: &syncBuffer{}}
		_, _ = c.stderr.Write([]byte(tt.stderr))
		done := make(chan bool, 1)
		go func() { done <- c.portTaken(t) }()
		if got := received(t, done, "portTaken with a FIFO as service.log"); got != tt.want {
			t.Errorf("portTaken %v with stderr %q, want %v", got, tt.stderr, tt.want)
		}
	}

	// A regular service.log is still read.
	dataDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dataDir, "logs", "service.log"),
		`{"msg":"cannot start the metrics endpoint","error":"listen tcp: bind: address already in use"}`+"\n")
	if c := (&child{dataDir: dataDir}); !c.portTaken(t) {
		t.Error("portTaken does not read a regular service.log")
	}
}
