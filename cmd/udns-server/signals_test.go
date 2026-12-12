package main

import (
	"context"
	"os"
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
				<-stuck.entered
				// SIGHUP, captured too, changes nothing.
				e.signal(syscall.SIGHUP)
				e.signal(sig)
				if code := waitExit(t, done); code != exitOK {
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
	if code := e.run("serve", "-h"); code != exitOK {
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
		e.run(args...)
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
		s := &server{sys: e.sys, logger: logger, sigs: sg}
		sig, code := s.wait(nil)
		if sig != syscall.SIGTERM || code != exitOK {
			t.Fatalf("wait returned %v, %d", sig, code)
		}
	}
	if reloads != 0 {
		t.Errorf("%d reloads before the shutdown request", reloads)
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
