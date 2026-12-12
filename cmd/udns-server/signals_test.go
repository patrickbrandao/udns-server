package main

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

// The tests of this file hold the findings of the review of task 035 on signals
// (task 043).

// enteringWriter blocks every write until released, like a standard output that
// nobody reads, and closes entered when the first write starts.
type enteringWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	buf     syncBuffer
}

func newEnteringWriter(t *testing.T) *enteringWriter {
	w := &enteringWriter{entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() { close(w.release) })
	return w
}

func (w *enteringWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return w.buf.Write(p)
}

// TestServeHelpStuckStdout reproduces the review of task 035: serve subscribes to the
// signals before it reads its options, and wrote its help with a write that nothing
// ended, so that with a full pipe as the standard output SIGTERM and SIGINT, captured,
// no longer ended the process. The signal now ends the write of the help.
func TestServeHelpStuckStdout(t *testing.T) {
	t.Parallel()
	for _, help := range []string{"-h", "--help", "-help"} {
		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
			t.Run(help+" "+signalName(sig), func(t *testing.T) {
				t.Parallel()
				e := newTestEnv(t, nil)
				stuck := newEnteringWriter(t)
				e.sys.stdout = stuck
				e.sys.stderrWait = time.Millisecond // the wait after the signal, for an output that is stuck
				done := make(chan int, 1)
				go func() { done <- e.run("serve", help) }()
				received(t, stuck.entered, "the write of the help")
				// SIGHUP, captured too, changes nothing.
				e.signal(syscall.SIGHUP)
				e.signal(sig)
				if code := waitEnd(t, done); code != exitOK {
					t.Errorf("exit code %d", code)
				}
				if !e.released() {
					t.Error("signals were not released")
				}
			})
		}
	}
}

// TestServeHelp checks that the help of serve still gets to a standard output that
// takes it, whole, with exit code 0.
func TestServeHelp(t *testing.T) {
	e := newTestEnv(t, nil)
	if code := e.runWithin("serve", "-h"); code != exitOK {
		t.Errorf("exit code %d", code)
	}
	out := e.stdout.String()
	if !strings.HasPrefix(out, "Usage: udns-server serve [--config <file>]\n") || !strings.Contains(out, "  --config <file>  ") ||
		e.stderr.String() != "" {
		t.Errorf("stdout %q, stderr %q", out, e.stderr.String())
	}
}

// TestOtherCommandsDoNotCaptureSignals checks that the commands that do not start a
// server never subscribe to signals: with a stuck output, SIGTERM and SIGINT keep their
// default effect and end the process (task 043).
func TestOtherCommandsDoNotCaptureSignals(t *testing.T) {
	for _, args := range [][]string{
		{"help"}, {"version"}, {"version", "-h"}, {"config", "check"}, {"config", "check", "-h"},
		{"config", "check", "--bogus"}, {"group", "secret", "-h"}, {"healthcheck", "-h"}, {"config"}, {"bogus"},
	} {
		e := newTestEnv(t, nil)
		e.runWithin(args...)
		if events := e.signalEvents(); len(events) != 0 {
			t.Errorf("%v: %v", args, events)
		}
	}
}

// TestReleaseParksSignals reproduces the review of task 035: the end of the
// subscription gave SIGTERM and SIGINT back their default effect before the process
// ended, so that a second signal just after the first one ended it by the signal,
// instead of with exit code 0. They are parked first, and only then unsubscribed, so
// that they are never without a subscription.
func TestReleaseParksSignals(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	_, done := startServe(t, e)
	e.signal(syscall.SIGTERM)
	if code := waitExit(t, done); code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	want := []string{
		"ignore broken pipe",
		"notify SIGTERM,SIGINT",
		"notify SIGHUP",
		"notify SIGTERM,SIGINT,SIGHUP",
		"stop SIGTERM,SIGINT",
		"stop SIGHUP",
	}
	if events := e.signalEvents(); !slices.Equal(events, want) {
		t.Errorf("signal events %q, want %q", events, want)
	}
}

// TestSubscriptionChannels checks that the shutdown and the reload have channels of
// their own: SIGTERM and SIGINT never reach the reload, and SIGHUP never the shutdown.
func TestSubscriptionChannels(t *testing.T) {
	e := newTestEnv(t, nil)
	sg := e.sys.subscribe()
	defer sg.release()
	e.mu.Lock()
	stop, reload := e.subs[sg.stop], e.subs[sg.reload]
	e.mu.Unlock()
	if signalNames(stop) != "SIGTERM,SIGINT" || signalNames(reload) != "SIGHUP" {
		t.Errorf("shutdown channel %v, reload channel %v", stop, reload)
	}
}

// TestReleaseEndsTheWatch checks that the end of the subscription ends the watch of
// the start, which would otherwise go on, and take a shutdown request, after it.
func TestReleaseEndsTheWatch(t *testing.T) {
	e := newTestEnv(t, nil)
	sg := e.sys.subscribe()
	sg.release()
	select {
	case <-sg.watched:
	default:
		t.Error("the watch of the start goes on after the release")
	}
	if sg.ctx.Err() == nil {
		t.Error("the context of the start goes on after the release")
	}
	sg.release() // a second call changes nothing
}

// TestWaitStopFirst reproduces the review of task 035: the priority of a shutdown
// request over a SIGHUP waiting, in wait, had only a test that a missing priority
// passed now and then. Here both are waiting, every time, a hundred times: without the
// priority, select picks the reload half of the time, and the test fails.
func TestWaitStopFirst(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	logger, err := ulog.New(ulog.Options{Server: "ns1.test", Service: []ulog.Destination{ulog.DestStdout},
		Stdout: &syncBuffer{}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()
	reloads := 0
	e.sys.load = func(config.Options) (*config.Config, error) {
		reloads++
		return nil, &config.Error{}
	}
	for range 100 {
		sg := &signals{stop: make(chan os.Signal, 1), reload: make(chan os.Signal, 1)}
		sg.reload <- syscall.SIGHUP
		sg.stop <- syscall.SIGTERM
		// A metrics endpoint that stopped at the same moment comes after the request too
		// (task 047).
		serveErr := make(chan error, 1)
		serveErr <- errors.New("the endpoint stopped")
		s := &server{sys: e.sys, logger: logger, sigs: sg}
		sig, code := waitWithin(t, s, serveErr)
		if sig != syscall.SIGTERM || code != exitOK {
			t.Fatalf("wait returned %v, %d", sig, code)
		}
	}
	if reloads != 0 {
		t.Errorf("%d reloads before the shutdown request", reloads)
	}
}

// TestWaitStopOvertakesReload reproduces the review of task 043: a SIGHUP sent just
// after SIGTERM or SIGINT was mostly handed over first, by the order of the signal
// numbers, and the server read the configuration, applied the new log level and logged
// it, and only then stopped. The shutdown request is looked for again once the SIGHUP
// is taken, and once the configuration is read: a request found then stops the server,
// without a reading in the first case, and with the reading dropped, unapplied and
// unreported, in the second (task 047).
func TestWaitStopOvertakesReload(t *testing.T) {
	for _, tt := range []struct {
		name     string
		at       string // when the request arrives: "taken" or "read"
		invalid  bool   // the new reading is invalid
		readings int
	}{
		{"before the reading", "taken", false, 0},
		{"during the reading", "read", false, 1},
		{"during an invalid reading", "read", true, 1},
	} {
		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
			t.Run(tt.name+" "+signalName(sig), func(t *testing.T) {
				e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
				cfg, err := e.sys.load(e.sys.configOptions(""))
				if err != nil {
					t.Fatal(err)
				}
				out := &syncBuffer{}
				logger, err := ulog.New(ulog.Options{Server: "ns1.test", Level: ulog.LevelInfo,
					Service: []ulog.Destination{ulog.DestStdout}, Stdout: out})
				if err != nil {
					t.Fatal(err)
				}
				sg := &signals{stop: make(chan os.Signal, 1), reload: make(chan os.Signal, 1)}
				readings := 0
				e.vars["UDNS_LOG_LEVEL"] = "debug"
				e.vars["UDNS_DNS_LISTEN"] = ":5353" // a change that needs a restart
				e.sys.load = func(o config.Options) (*config.Config, error) {
					readings++
					if tt.at == "read" {
						sg.stop <- sig
					}
					if tt.invalid {
						return nil, &config.Error{}
					}
					return config.Load(o)
				}
				if tt.at == "taken" {
					e.sys.hupTaken = func() { sg.stop <- sig }
				}
				sg.reload <- syscall.SIGHUP
				s := &server{sys: e.sys, opts: e.sys.configOptions(""), cfg: cfg, logger: logger, sigs: sg}
				got, code := waitWithin(t, s, nil)
				if err := logger.Shutdown(context.Background()); err != nil {
					t.Fatal(err)
				}
				if got != sig || code != exitOK || readings != tt.readings {
					t.Errorf("wait returned %v, %d after %d readings; want %v, 0 after %d", got, code, readings, sig,
						tt.readings)
				}
				if logger.Level() != ulog.LevelInfo || out.String() != "" {
					t.Errorf("the reading was applied: level %v, records:\n%s", logger.Level(), out.String())
				}
			})
		}
	}

	// Without a request, the same reading is applied.
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	cfg, err := e.sys.load(e.sys.configOptions(""))
	if err != nil {
		t.Fatal(err)
	}
	out := &syncBuffer{}
	logger, err := ulog.New(ulog.Options{Server: "ns1.test", Level: ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout}, Stdout: out})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()
	e.vars["UDNS_LOG_LEVEL"] = "debug"
	sg := &signals{stop: make(chan os.Signal, 1), reload: make(chan os.Signal, 1)}
	e.sys.hupTaken = func() {}
	sg.reload <- syscall.SIGHUP
	s := &server{sys: e.sys, opts: e.sys.configOptions(""), cfg: cfg, logger: logger, sigs: sg}
	done := make(chan os.Signal, 1)
	go func() {
		sig, _ := s.wait(nil)
		done <- sig
	}()
	waitRecord(t, out.String, "configuration reloaded")
	sg.stop <- syscall.SIGTERM
	select {
	case sig := <-done:
		if sig != syscall.SIGTERM || logger.Level() != ulog.LevelDebug {
			t.Errorf("wait returned %v, level %v", sig, logger.Level())
		}
	case <-time.After(endLimit):
		t.Fatalf("wait did not end within %v", endLimit)
	}
}

// TestServeNoReloadAfterStopping checks that a SIGHUP that arrives once the server
// logs stopping, during the shutdown, never reads the configuration again: the
// subscription goes on until the process ends, and nobody takes the SIGHUP.
func TestServeNoReloadAfterStopping(t *testing.T) {
	e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout"})
	readings := 0
	load := e.sys.load
	var mu sync.Mutex
	e.sys.load = func(o config.Options) (*config.Config, error) {
		mu.Lock()
		readings++
		mu.Unlock()
		return load(o)
	}
	sent := make(chan bool, 1)
	e.sys.stdout = &hupOnRecord{e: e, at: `"msg":"stopping"`, sent: sent}
	_, done := startServe(t, e)
	e.signal(syscall.SIGTERM)
	if code := waitExit(t, done); code != exitOK {
		t.Errorf("exit code %d, stderr %q", code, e.stderr.String())
	}
	select {
	case delivered := <-sent:
		if !delivered {
			t.Error("the SIGHUP after stopping found no room")
		}
	default:
		t.Fatal("no stopping record")
	}
	mu.Lock()
	defer mu.Unlock()
	if readings != 1 {
		t.Errorf("%d readings of the configuration, want 1: the start", readings)
	}
}

// hupOnRecord is a standard output that delivers SIGHUP when the record at is
// written, and then keeps nothing.
type hupOnRecord struct {
	e    *testEnv
	at   string
	once sync.Once
	sent chan<- bool
}

func (w *hupOnRecord) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.at) {
		w.once.Do(func() { w.sent <- w.e.trySignal(syscall.SIGHUP) })
	}
	return len(p), nil
}

// TestParkedHasRoom checks that the channel that keeps the signals subscribed after
// the release has room for a signal, as signal.Notify asks of every channel.
func TestParkedHasRoom(t *testing.T) {
	e := newTestEnv(t, nil)
	if c := e.sys.parked(); cap(c) == 0 || c != e.sys.parked() {
		t.Errorf("parked channel of capacity %d, the same each time: %v", cap(c), c == e.sys.parked())
	}
}

// TestMetricsRequestsOutliveTheStart checks that the requests to the metrics endpoint
// do not end with the context of the start, which a shutdown request during the start
// ends: the shutdown waits for them, within its own limit.
func TestMetricsRequestsOutliveTheStart(t *testing.T) {
	e := newTestEnv(t, nil)
	cfg, err := e.sys.load(e.sys.configOptions(""))
	if err != nil {
		t.Fatal(err)
	}
	logger, err := ulog.New(ulog.Options{Server: "ns1.test", Service: []ulog.Destination{ulog.DestStdout},
		Stdout: &syncBuffer{}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Shutdown(context.Background()) }()
	s := &server{sys: e.sys, cfg: cfg, logger: logger, start: time.Now()}
	ctx, cancel := context.WithCancel(t.Context())
	srv, _, _, err := s.startMetrics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	cancel()
	if err := srv.BaseContext(nil).Err(); err != nil {
		t.Errorf("the context of the requests ended with the start: %v", err)
	}
}

// recordTimers makes the timers of the waits for the standard error record their
// durations.
func recordTimers(e *testEnv) func() []time.Duration {
	var mu sync.Mutex
	var list []time.Duration
	e.sys.newTimer = func(d time.Duration) *time.Timer {
		mu.Lock()
		defer mu.Unlock()
		list = append(list, d)
		return time.NewTimer(d)
	}
	return func() []time.Duration {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(list)
	}
}

// TestReloadRecordBeforeTheNewLevel reproduces the reviews of tasks 047 and 051: the new
// log level applied before configuration reloaded was logged, so that a reload from info
// to warn left no record of itself; then the record took the level in use, warn or
// error, which set off the alerts of the operator on a normal event. The record is
// always info (D-0053), and leaves when the old level or the new one lets info through:
// exactly one record then, with the new level in log_level, and none when both are
// above info (task 053).
func TestReloadRecordBeforeTheNewLevel(t *testing.T) {
	levels := []string{"debug", "info", "warn", "error"}
	for _, from := range levels {
		for _, to := range levels {
			t.Run(from+" to "+to, func(t *testing.T) {
				e := newTestEnv(t, map[string]string{"UDNS_LOG_SERVICE": "stdout", "UDNS_LOG_LEVEL": from})
				cfg, err := e.sys.load(e.sys.configOptions(""))
				if err != nil {
					t.Fatal(err)
				}
				out := &syncBuffer{}
				logger, err := ulog.New(ulog.Options{Server: "ns1.test", Level: logLevel(cfg.Log.Level),
					Service: []ulog.Destination{ulog.DestStdout}, Stdout: out})
				if err != nil {
					t.Fatal(err)
				}
				e.vars["UDNS_LOG_LEVEL"] = to
				next, err := e.sys.load(e.sys.configOptions(""))
				if err != nil {
					t.Fatal(err)
				}
				s := &server{sys: e.sys, cfg: cfg, logger: logger}
				s.reload(next, nil)
				if err := logger.Shutdown(context.Background()); err != nil {
					t.Fatal(err)
				}
				var got []map[string]any
				for _, r := range records(t, out.String()) {
					if r["msg"] == "configuration reloaded" {
						got = append(got, r)
					}
				}
				admits := func(l string) bool { return logLevel(config.LogLevel(l)) <= ulog.LevelInfo }
				want := 0
				if admits(from) || admits(to) {
					want = 1
				}
				if len(got) != want {
					t.Errorf("reload records %v; want %d", got, want)
				}
				for _, r := range got {
					if r["log_level"] != to || r["level"] != "info" {
						t.Errorf("reload record %v; want log_level %s and level info", r, to)
					}
				}
				if logger.Level().String() != to {
					t.Errorf("level %v after the reload, want %s", logger.Level(), to)
				}
			})
		}
	}
}

// systemFields classifies every field of system, for TestNewSystemHasNoTestHooks.
var systemFields = map[string]string{
	// Dependencies on the process: newSystem sets them.
	"stdout": "dependency", "stderr": "dependency", "lookupEnv": "dependency", "environ": "dependency",
	"hostname": "dependency", "notify": "dependency", "stopNotify": "dependency", "ignore": "dependency",
	"exit": "dependency", "now": "dependency", "newTimer": "dependency", "shutdownLimit": "dependency",
	"startWait": "dependency", "stderrWait": "dependency", "load": "dependency", "newLogger": "dependency",
	"listen": "dependency",
	// State of the process: zero in newSystem, set as the commands run (profile by
	// runSystem, park by parked).
	"profile": "state", "stderrMu": "state", "stdoutMu": "state", "park": "state", "parkOnce": "state",
	// Hooks of the tests: zero in newSystem, and never set by the code of the server.
	"started": "hook", "hupTaken": "hook",
}

// TestNewSystemHasNoTestHooks reproduces the reviews of tasks 047 and 051: a hook that
// only the tests set, such as hupTaken, set in newSystem passed every test, while the
// server ran it on each SIGHUP; then a hook that is not a function, or one set in run
// after newSystem, passed too. Every field of system, of any type, is classified in
// systemFields: a dependency, which newSystem sets; state, which it leaves zero; or a
// hook of the tests, which it leaves zero and which no file of the server, run and
// main included, assigns. A new field fails until it is classified (task 053).
func TestNewSystemHasNoTestHooks(t *testing.T) {
	v := reflect.ValueOf(newSystem(io.Discard, io.Discard)).Elem()
	var hooks []string
	seen := map[string]bool{}
	for i := range v.NumField() {
		name := v.Type().Field(i).Name
		seen[name] = true
		kind, ok := systemFields[name]
		switch {
		case !ok:
			t.Errorf("system.%s is not classified in systemFields as a dependency, state or a hook of the tests", name)
		case kind == "dependency" && v.Field(i).IsZero():
			t.Errorf("newSystem leaves the dependency %s unset", name)
		case kind != "dependency" && !v.Field(i).IsZero():
			t.Errorf("newSystem sets %s, %s that must start zero", name, kind)
		}
		if kind == "hook" {
			hooks = append(hooks, name)
		}
	}
	for name := range systemFields {
		if !seen[name] {
			t.Errorf("systemFields classifies %s, which system does not have", name)
		}
	}
	if len(hooks) == 0 {
		t.Fatal("no hook of the tests found in system")
	}
	for _, where := range hookAssignments(t, hooks) {
		t.Errorf("the server sets a hook of the tests: %s", where)
	}
}

// hookAssignments returns where the files of the server, the ones of this package that
// are not tests, set a field named in hooks: by assignment, or in a system literal.
func hookAssignments(t *testing.T, hooks []string) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var found []string
	parsed := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed++
		hook := func(e ast.Expr) bool {
			switch x := e.(type) {
			case *ast.SelectorExpr:
				return slices.Contains(hooks, x.Sel.Name)
			case *ast.Ident:
				return slices.Contains(hooks, x.Name)
			}
			return false
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for _, lhs := range x.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && hook(sel) {
						found = append(found, fset.Position(lhs.Pos()).String())
					}
				}
			case *ast.CompositeLit:
				if id, ok := x.Type.(*ast.Ident); ok && id.Name == "system" {
					for _, elt := range x.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok && hook(kv.Key) {
							found = append(found, fset.Position(kv.Pos()).String())
						}
					}
				}
			}
			return true
		})
	}
	if parsed == 0 {
		t.Fatal("no file of the server found to look for the hooks of the tests")
	}
	return found
}
