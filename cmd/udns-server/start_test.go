package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// silentResolver returns a resolver whose DNS server never answers, as with a
// network that drops the queries: a lookup ends only with its context, or after the
// timeouts of the resolver, many seconds later.
func silentResolver(t *testing.T) *net.Resolver {
	t.Helper()
	var lc net.ListenConfig
	silent, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", silent.LocalAddr().String())
	}}
}

// TestServeStopWhileResolving reproduces the review of task 029: with metrics.listen
// on a host name and a DNS server that never answers, SIGTERM during the start was
// handled only when the lookup gave up, 19 seconds later with two servers. The lookup
// now ends with the signal, and the server shuts down at once, with exit code 0.
func TestServeStopWhileResolving(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_METRICS_LISTEN": "metrics.example.test:9153", "UDNS_LOG_SERVICE": "stdout"})
	resolver := silentResolver(t)
	entered := make(chan struct{})
	ended := make(chan error, 1)
	e.sys.listen = func(ctx context.Context, network, address string) (net.Listener, error) {
		close(entered)
		host, _, err := net.SplitHostPort(address)
		if err != nil || network != "tcp" {
			t.Errorf("listen %s %s: %v", network, address, err)
		}
		// The lookup of net.ListenConfig.Listen, which ends with ctx.
		_, err = resolver.LookupIPAddr(ctx, host)
		if err == nil {
			err = errors.New("the lookup succeeded")
		}
		ended <- ctx.Err()
		return nil, err
	}
	done := make(chan int, 1)
	go func() { done <- e.run("serve") }()
	select {
	case <-entered:
	case <-time.After(startTimeout):
		t.Fatal("serve did not open the metrics endpoint")
	}
	e.signal(syscall.SIGTERM)
	if code := waitExit(t, done); code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	if err := received(t, ended, "the end of the lookup"); !errors.Is(err, context.Canceled) {
		t.Errorf("the lookup ended without the signal: context %v", err)
	}
	out := e.stdout.String()
	if r := record(t, out, "stopping"); r == nil || r["signal"] != "SIGTERM" {
		t.Errorf("stopping record: %v", r)
	}
	for msg, want := range map[string]bool{"stopped": true, "started": false, "cannot start the metrics endpoint": false} {
		if hasRecord(t, out, msg) != want {
			t.Errorf("record %q: want %v in\n%s", msg, want, out)
		}
	}
	if e.stderr.String() != "" || !e.released() {
		t.Errorf("stderr %q, signals released %v", e.stderr.String(), e.released())
	}
}

// TestServeStopBeforeListen stops serve between the start of the logs and the
// opening of the metrics endpoint: the endpoint opens, as its address needs no
// lookup, and the server shuts down at once without being ready.
func TestServeStopBeforeListen(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	e.sys.newLogger = func(o ulog.Options) (*ulog.Logger, error) {
		e.signal(syscall.SIGINT)
		return ulog.New(o)
	}
	e.listenAnywhere()
	listen := e.sys.listen
	e.sys.listen = func(ctx context.Context, network, address string) (net.Listener, error) {
		<-ctx.Done() // the signal came before
		return listen(ctx, network, address)
	}
	started := false
	e.sys.started = func(string) { started = true }
	if code := e.runWithin("serve"); code != exitOK || started {
		t.Errorf("exit code %d, started %v, stderr %q", code, started, e.stderr.String())
	}
	if r := record(t, e.stdout.String(), "stopping"); r == nil || r["signal"] != "SIGINT" {
		t.Errorf("stopping record: %v", r)
	}
	if !hasRecord(t, e.stdout.String(), "stopped") || hasRecord(t, e.stdout.String(), "started") {
		t.Errorf("stdout:\n%s", e.stdout.String())
	}
}

// TestServeStartErrorSignalBefore reproduces the cause of the unstable test of the
// review of task 032: SIGTERM arrived during the start, before the logs failed to
// start, and the wait for that message ignored it, because the wait subscribed to
// signals by itself; with the standard error stuck, the process waited the whole
// startWait. The signal now ends the wait however early it came.
func TestServeStartErrorSignalBefore(t *testing.T) {
	t.Parallel()
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(signalName(sig), func(t *testing.T) {
			t.Parallel()
			e := newTestEnv(t, nil)
			stuck := &blockingWriter{release: make(chan struct{})}
			t.Cleanup(stuck.unblock)
			e.sys.stderr = stuck
			e.sys.startWait = time.Hour
			e.sys.newLogger = func(ulog.Options) (*ulog.Logger, error) {
				e.signal(sig)
				return nil, errors.New("the folder of the logs cannot be made")
			}
			done := make(chan int, 1)
			go func() { done <- e.run("serve") }()
			if code := waitEnd(t, done); code != exitFailure {
				t.Errorf("exit code %d", code)
			}
		})
	}
}

// reloadGate makes the readings of the configuration after the first one, which are
// the reloads of SIGHUP, wait until the test lets them go.
type reloadGate struct {
	calls   atomic.Int32
	entered chan struct{} // receives once per reload that starts
	release chan struct{} // each reload waits for one value
}

// reloadStarted waits until a reload starts. startTimeout is only a safety net.
func (g *reloadGate) reloadStarted(t *testing.T) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(startTimeout):
		t.Fatal("no reload started")
	}
}

func newReloadGate(e *testEnv) *reloadGate {
	g := &reloadGate{entered: make(chan struct{}, 16), release: make(chan struct{}, 16)}
	e.listenAnywhere() // a second start, on another port, would read the configuration again
	load := e.sys.load
	e.sys.load = func(o config.Options) (*config.Config, error) {
		if g.calls.Add(1) > 1 {
			g.entered <- struct{}{}
			<-g.release
		}
		return load(o)
	}
	return g
}

// TestServeStopAfterSIGHUPBurst reproduces the review of task 029: SIGTERM sent just
// after a burst of SIGHUP, while a reload was slow, found the only channel of signals
// full of SIGHUP and was lost; the server went on. The shutdown request has a channel
// of its own and is never lost, and it is handled as soon as the reading under way
// ends, before the SIGHUP still waiting; that reading is dropped (task 047).
func TestServeStopAfterSIGHUPBurst(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	gate := newReloadGate(e)
	_, done := startServe(t, e)

	e.signal(syscall.SIGHUP)
	gate.reloadStarted(t) // the reload is under way, and slow
	for range 20 {
		e.trySignal(syscall.SIGHUP)
	}
	if !e.trySignal(syscall.SIGTERM) {
		t.Error("SIGTERM was lost behind SIGHUP")
	}
	gate.release <- struct{}{}
	// The shutdown follows at once: a request lost behind the reading fails within
	// endLimit (task 051).
	if code := waitEnd(t, done); code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	if n := gate.calls.Load(); n != 2 {
		t.Errorf("%d readings of the configuration, want 2: the start and the reload under way", n)
	}
	out := e.stdout.String()
	if r := record(t, out, "stopping"); r == nil || r["signal"] != "SIGTERM" {
		t.Errorf("stopping record: %v", r)
	}
	if hasRecord(t, out, "configuration reloaded") {
		t.Errorf("the reading under way was applied after the shutdown request:\n%s", out)
	}
}

// TestServeSIGHUPMerge checks that SIGHUP that arrive during a reload merge into a
// single reload after it.
func TestServeSIGHUPMerge(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	gate := newReloadGate(e)
	_, done := startServe(t, e)

	e.signal(syscall.SIGHUP)
	gate.reloadStarted(t)
	delivered := 0
	for range 5 {
		if e.trySignal(syscall.SIGHUP) {
			delivered++
		}
	}
	if delivered != 1 {
		t.Errorf("%d SIGHUP waiting, want 1", delivered)
	}
	gate.release <- struct{}{}
	gate.reloadStarted(t) // the single reload of the SIGHUP that waited
	gate.release <- struct{}{}
	waitFor(t, startTimeout, "two reloads", func() bool {
		return strings.Count(e.stdout.String(), `"msg":"configuration reloaded"`) == 2
	})
	e.signal(syscall.SIGTERM)
	if code := waitExit(t, done); code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	if n := gate.calls.Load(); n != 3 {
		t.Errorf("%d readings of the configuration, want 3: the start and two reloads", n)
	}
}

// lostQueueLine is a line of the report of the records lost by the general queue.
var lostQueueLine = regexp.MustCompile(`^udns-server serve: log records lost: queue general: \d+ not queued$`)

// TestServeMetricsErrorFlushesWhileWaiting reproduces the review of task 029: the
// logs of a failed start must be written while the message waits for the standard
// error (task 029), but writing them before or after the message failed no test.
// Here each output waits for the other: the record of the error reaches the standard
// output only once the message is being written, and the message is written only once
// the shutdown of the logs has begun. Only both at the same time end well: with the
// message first, the logs never shut down while it waits; with the logs first, they
// give up after their flush limit, and say so.
func TestServeMetricsErrorFlushesWhileWaiting(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	e := newTestEnv(t, map[string]string{"UDNS_METRICS_LISTEN": ln.Addr().String(), "UDNS_LOG_SERVICE": "stdout"})
	var logger atomic.Pointer[ulog.Logger]
	e.sys.newLogger = func(o ulog.Options) (*ulog.Logger, error) {
		l, err := ulog.New(o)
		logger.Store(l)
		return l, err
	}
	messageStarted := make(chan struct{})
	stdout := &gatedOutput{gate: messageStarted, at: "cannot start the metrics endpoint"}
	e.sys.stdout = stdout
	stderr := &shutdownGate{started: messageStarted, logger: &logger}
	e.sys.stderr = stderr
	e.sys.startWait = time.Hour
	e.sys.stderrWait = time.Hour // the report waits for its write, which never blocks for long

	// The shutdownGate gives up after startTimeout, and says why.
	if code := e.runFor(startTimeout+endLimit, "serve"); code != exitFailure {
		t.Errorf("exit code %d", code)
	}
	if stderr.failure != "" {
		t.Error(stderr.failure)
	}
	lines := strings.Split(strings.TrimSuffix(stderr.buf.String(), "\n"), "\n")
	if !strings.HasPrefix(lines[0], "udns-server serve: cannot start the metrics endpoint: ") {
		t.Errorf("stderr %q", stderr.buf.String())
	}
	for _, line := range lines[1:] {
		// The probes of shutdownGate that found the logs shut down are counted.
		if !lostQueueLine.MatchString(line) {
			t.Errorf("stderr line %q; the logs were not written in time:\n%s", line, stderr.buf.String())
		}
	}
	if !hasRecord(t, stdout.buf.String(), "cannot start the metrics endpoint") {
		t.Errorf("stdout:\n%s", stdout.buf.String())
	}
}

// gatedOutput holds the first write that contains at until gate is closed, and keeps
// what is written.
type gatedOutput struct {
	gate <-chan struct{}
	at   string
	buf  syncBuffer
}

func (w *gatedOutput) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.at) {
		<-w.gate
	}
	return w.buf.Write(p)
}

// shutdownGate is a standard error whose first write closes started and then waits
// until the logger has begun to shut down: a record logged then is dropped, which the
// counts of the logger tell. It gives up after startTimeout and keeps the failure.
type shutdownGate struct {
	started chan struct{}
	logger  *atomic.Pointer[ulog.Logger]
	once    sync.Once
	failure string
	buf     syncBuffer
}

func (w *shutdownGate) Write(p []byte) (int, error) {
	w.once.Do(func() {
		close(w.started)
		deadline := time.Now().Add(startTimeout)
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			l := w.logger.Load()
			before := l.Stats().General.Dropped
			l.Info("probe")
			if l.Stats().General.Dropped > before {
				return
			}
			if time.Now().After(deadline) {
				w.failure = "the logs did not shut down while the message waited"
				return
			}
			<-tick.C
		}
	})
	return w.buf.Write(p)
}

// TestFlushLogsWaitsForTheReport checks that the report of flushLogs waits for its
// write up to stderrWait of the system, which the tests make long so that they wait
// for a fact, not for time.
func TestFlushLogsWaitsForTheReport(t *testing.T) {
	e := newTestEnv(t, nil)
	w := newGateWriter()
	e.sys.stderr = w
	e.sys.stderrWait = time.Hour
	logger, err := ulog.New(ulog.Options{Server: "ns1.test", Service: []ulog.Destination{ulog.DestStdout},
		Stdout: failingWriter{}, File: ulog.FileOptions{Dir: filepath.Join(t.TempDir(), "logs")}})
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("record")
	go func() {
		<-w.entered
		close(w.release)
	}()
	timers := recordTimers(e)
	(&server{sys: e.sys, logger: logger}).flushLogs(t.Context())
	if want := "udns-server serve: log records lost: destination stdout: 0 dropped, 1 failed\n"; w.buf.String() != want {
		t.Errorf("stderr %q, want %q", w.buf.String(), want)
	}
	// The wait is the one of the system, not the constant stderrWait (task 043).
	if got := timers(); !slices.Equal(got, []time.Duration{time.Hour}) {
		t.Errorf("waits for the standard error %v, want [1h]", got)
	}
}

// TestServeRealFailureAfterStop reproduces the review of task 035: a metrics address
// in use, with SIGTERM received earlier in the start, ended with exit code 0, an empty
// standard error and no record of the error, as if the start had been interrupted by
// the signal. A real failure of the start is one whenever the signal came (D-0053).
func TestServeRealFailureAfterStop(t *testing.T) {
	var lc net.ListenConfig
	taken, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(signalName(sig), func(t *testing.T) {
			e := newTestEnv(t, map[string]string{"UDNS_METRICS_LISTEN": taken.Addr().String(), "UDNS_LOG_SERVICE": "stdout"})
			e.sys.startWait = time.Hour
			e.sys.stderrWait = time.Hour // the standard error takes the message at once
			listen := e.sys.listen
			e.sys.listen = func(ctx context.Context, network, address string) (net.Listener, error) {
				e.signal(sig)
				<-ctx.Done() // the signal came before the address was opened
				return listen(ctx, network, address)
			}
			if code := e.runWithin("serve"); code != exitFailure {
				t.Errorf("exit code %d", code)
			}
			if !strings.HasPrefix(e.stderr.String(), "udns-server serve: cannot start the metrics endpoint: ") ||
				!strings.Contains(e.stderr.String(), "address already in use") {
				t.Errorf("stderr %q", e.stderr.String())
			}
			out := e.stdout.String()
			if r := record(t, out, "cannot start the metrics endpoint"); r == nil || r["level"] != "error" {
				t.Errorf("error record %v in\n%s", r, out)
			}
			for _, msg := range []string{"started", "stopping"} {
				if hasRecord(t, out, msg) {
					t.Errorf("record %q in\n%s", msg, out)
				}
			}
			if !e.released() {
				t.Error("signals were not released")
			}
		})
	}
}

// TestServeInterruptedStart checks the other side of TestServeRealFailureAfterStop: an
// error that only says that the start was interrupted by the shutdown request, as net
// returns it, is no failure, and the server shuts down with exit code 0.
func TestServeInterruptedStart(t *testing.T) {
	for name, wrap := range map[string]func(error) error{
		"context": func(err error) error { return err },
		"wrapped": func(err error) error {
			return &net.OpError{Op: "listen", Net: "tcp", Err: fmt.Errorf("lookup: %w", err)}
		},
		"dnserror": func(err error) error {
			return &net.OpError{Op: "listen", Net: "tcp", Err: &net.DNSError{Err: err.Error(), UnwrapErr: err}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
			e.sys.listen = func(ctx context.Context, _, _ string) (net.Listener, error) {
				e.signal(syscall.SIGTERM)
				<-ctx.Done()
				return nil, wrap(ctx.Err())
			}
			if code := e.runWithin("serve"); code != exitOK || e.stderr.String() != "" {
				t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
			}
			out := e.stdout.String()
			if hasRecord(t, out, "cannot start the metrics endpoint") || !hasRecord(t, out, "stopped") {
				t.Errorf("stdout:\n%s", out)
			}
		})
	}
	// Without a shutdown request, the same error is a failure.
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	e.sys.listen = func(context.Context, string, string) (net.Listener, error) {
		return nil, fmt.Errorf("lookup: %w", context.Canceled)
	}
	if code := e.runWithin("serve"); code != exitFailure || !strings.Contains(e.stderr.String(), "cannot start the metrics endpoint") {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
}

// TestStartErrorWrittenAfterStop reproduces the review of task 035: with SIGTERM
// received before, the wait for the message of a failed start ended before the write
// had even begun, and the only report of the failure was lost on a standard error that
// worked. The message is always tried; the signal only cuts short the wait for a
// standard error that is stuck.
func TestStartErrorWrittenAfterStop(t *testing.T) {
	t.Parallel()
	t.Run("slow", func(t *testing.T) {
		e := newTestEnv(t, nil)
		e.sys.stderrWait = time.Hour
		w := newGateWriter()
		e.sys.stderr = w
		go func() {
			<-w.entered
			close(w.release) // the standard error takes the message, a moment later
		}()
		stop := make(chan struct{})
		close(stop)
		if !writeWithin(t, e, stop) || w.buf.String() != "message\n" {
			t.Errorf("message not written: %q", w.buf.String())
		}
	})

	t.Run("stuck", func(t *testing.T) {
		e := newTestEnv(t, nil)
		e.sys.stderrWait = time.Millisecond
		stuck := newEnteringWriter(t)
		e.sys.stderr = stuck
		timers := recordTimers(e)
		stop := make(chan struct{})
		close(stop)
		if writeWithin(t, e, stop) {
			t.Error("a stuck write was reported as written")
		}
		if got := timers(); !slices.Equal(got, []time.Duration{time.Hour, time.Millisecond}) {
			t.Errorf("waits %v, want the limit and then stderrWait", got)
		}
	})

	for _, tt := range startFailures {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t, tt.vars)
			e.sys.startWait = time.Hour
			e.sys.stderrWait = time.Hour
			w := newGateWriter()
			e.sys.stderr = w
			// The signal comes before the failure, and the standard error takes the message
			// only after the wait has begun.
			// The delivery never blocks, as with signal.Notify: a channel without room for
			// the signal does not get it (task 047).
			e.sys.notify = func(c chan<- os.Signal, sig ...os.Signal) {
				if slices.Contains(sig, os.Signal(syscall.SIGTERM)) {
					select {
					case c <- syscall.SIGTERM:
					default:
					}
				}
			}
			go func() {
				<-w.entered
				close(w.release)
			}()
			if code := e.runWithin(tt.args...); code != tt.code || !strings.Contains(w.buf.String(), tt.want) {
				t.Errorf("exit code %d, stderr %q", code, w.buf.String())
			}
		})
	}
}

// writeWithin writes a message to the standard error of e with a limit of an hour and
// stop, and returns whether it was written in time. A wait that the closed stop does
// not cut short fails the test within endLimit, instead of waiting for the hour (task
// 047).
func writeWithin(t *testing.T, e *testEnv, stop <-chan struct{}) bool {
	t.Helper()
	written := make(chan bool, 1)
	go func() { written <- e.sys.writeStderr(time.Hour, stop, "message\n") }()
	select {
	case ok := <-written:
		return ok
	case <-time.After(endLimit):
		t.Fatalf("the wait for the standard error did not end within %v: the signal did not cut it short", endLimit)
		return false
	}
}
