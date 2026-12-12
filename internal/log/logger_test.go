package log

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoggerWritesJSONLines(t *testing.T) {
	out := newCollector()
	clock := newFakeClock()
	l := mustNew(t, Options{
		Server:  "ns1",
		Service: []Destination{DestStdout},
		Stdout:  out,
		Now:     clock.Now,
	})
	l.Info("started", String("version", "0.0.1"))
	lines := out.wait(t, 1)
	m := decode(t, lines[0])
	want := map[string]any{
		"time": "2026-12-11T12:00:00.000000Z", "level": "info", "type": "service",
		"msg": "started", "server": "ns1", "version": "0.0.1",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %#v, want %#v", k, m[k], v)
		}
	}
}

func TestLoggerLevelsAndRoutes(t *testing.T) {
	service := newCollector()
	dir := t.TempDir()
	l := mustNew(t, Options{
		Server:  "ns1",
		Level:   LevelWarn,
		Service: []Destination{DestStdout, DestStdout},
		Query:   []Destination{DestFile},
		Debug:   []Destination{DestFile},
		File:    FileOptions{Dir: dir},
		Stdout:  service,
	})

	if l.Enabled(TypeService, LevelInfo) || !l.Enabled(TypeService, LevelWarn) {
		t.Error("service level filter is wrong")
	}
	if !l.Enabled(TypeQuery, LevelDebug) || !l.Enabled(TypeSecurity, LevelDebug) || l.Enabled(numTypes, LevelError) {
		t.Error("query, security or unknown types are wrong")
	}
	l.Debug("hidden")
	l.Info("hidden")
	l.Warn("shown 1")
	l.Error("shown 2")
	l.Security(LevelInfo, "login", String("user", "alice"))
	l.Log(TypeQuery, LevelInfo, "query")
	l.Log(TypeDebug, LevelDebug, "debug")

	l.SetLevel(LevelDebug)
	if l.Level() != LevelDebug {
		t.Errorf("Level() = %v", l.Level())
	}
	l.Debug("shown 3")
	shutdown(t, l, waitTimeout)

	// Security records follow the service destinations; the duplicate destination
	// writes once. Security records go through another queue, so their order relative
	// to service records is not fixed.
	var msgs []string
	logins := 0
	for _, line := range service.Lines() {
		m := decode(t, line)
		if m["type"] == "security" {
			logins++
			continue
		}
		msg, _ := m["msg"].(string)
		msgs = append(msgs, msg)
	}
	if got := strings.Join(msgs, ","); got != "shown 1,shown 2,shown 3" || logins != 1 {
		t.Errorf("service output = %v, %d security records", msgs, logins)
	}
	for name, msg := range map[string]string{"query.log": "query", "debug.log": "debug"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if m := decode(t, strings.TrimSpace(string(data))); m["msg"] != msg {
			t.Errorf("%s = %s", name, data)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "service.log")); err == nil {
		t.Error("service.log created without service records")
	}
}

func TestSecurityDestinations(t *testing.T) {
	// Security records are never turned off (D-0053): an empty list uses the service
	// destinations, and without those, the standard output.
	service, fallback, security := newCollector(), newCollector(), newCollector()
	l := mustNew(t, Options{Service: []Destination{DestStdout}, Security: []Destination{}, Stdout: service})
	l.Security(LevelError, "with service")
	l0 := mustNew(t, Options{Stdout: fallback})
	for _, typ := range []Type{TypeService, TypeQuery, TypeDebug} {
		if l0.Enabled(typ, LevelError) {
			t.Errorf("%v enabled without destinations", typ)
		}
	}
	if !l0.Enabled(TypeSecurity, LevelDebug) {
		t.Error("security records turned off without destinations")
	}
	l0.Security(LevelInfo, "without destinations")
	l2 := mustNew(t, Options{Security: []Destination{DestStdout}, Stdout: security})
	if l2.Enabled(TypeService, LevelError) {
		t.Error("service records enabled without destinations")
	}
	l2.Security(LevelWarn, "tsig refused")
	for c, msg := range map[*collector]string{service: "with service", fallback: "without destinations", security: "tsig refused"} {
		if m := decode(t, c.wait(t, 1)[0]); m["type"] != "security" || m["msg"] != msg {
			t.Errorf("record = %v, want %q", m, msg)
		}
	}
}

func TestNilLogger(t *testing.T) {
	var l *Logger
	l.Info("x")
	l.Security(LevelError, "x")
	l.SetLevel(LevelDebug)
	if l.Enabled(TypeService, LevelError) || l.Level() != LevelError {
		t.Error("nil logger enabled")
	}
	if err := l.Shutdown(context.Background()); err != nil {
		t.Error(err)
	}
	if s := l.Stats(); s.General.Cap != 0 || len(s.Destinations) != 0 {
		t.Errorf("Stats() = %+v", s)
	}
}

func TestNewErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tests := map[string]Options{
		"unknown destination": {Service: []Destination{"journal"}},
		"file without dir":    {Service: []Destination{DestFile}},
		"dir is a file":       {Service: []Destination{DestFile}, File: FileOptions{Dir: filepath.Join(file, "logs")}},
		"negative size":       {Service: []Destination{DestFile}, File: FileOptions{Dir: t.TempDir(), MaxSize: -1}},
		"remote without addr": {Service: []Destination{DestStdout, DestSyslogRemote}},
		"remote bad scheme":   {Service: []Destination{DestFile, DestSyslogRemote}, File: FileOptions{Dir: t.TempDir()}, Remote: RemoteOptions{Address: "http://x"}},
		"negative capacity":   {GeneralCapacity: -1},
	}
	for name, opts := range tests {
		if l, err := New(opts); err == nil {
			_ = l.Shutdown(context.Background())
			t.Errorf("%s: New succeeded", name)
		}
	}
}

// TestShutdownFlushesEverything checks that every record accepted is written on shutdown.
// The general dispatcher is held until Shutdown, so that every record is still in the entry
// queue when Shutdown starts, however the goroutines are scheduled, even on one processor;
// and the records fit in every queue they go through (2n in the general part of the file
// destination, whose capacity is DefaultOutputCapacity), so that none is dropped.
func TestShutdownFlushesEverything(t *testing.T) {
	out := newCollector()
	dir := t.TempDir()
	l, err := New(Options{
		Service:     []Destination{DestStdout, DestFile},
		Query:       []Destination{DestFile},
		File:        FileOptions{Dir: dir},
		Stdout:      out,
		holdGeneral: make(chan struct{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	const n = DefaultOutputCapacity / 2
	for i := range n {
		l.Info("service", Int("i", i))
		l.Log(TypeQuery, LevelInfo, "query", Int("i", i))
	}
	if s := l.Stats().General; s.Dropped != 0 || s.Len != 2*n {
		t.Fatalf("entry queue %+v, want %d records and none dropped", s, 2*n)
	}
	shutdown(t, l, waitTimeout)

	if got := len(out.Lines()); got != n {
		t.Errorf("stdout has %d lines, want %d", got, n)
	}
	for _, name := range []string{"service.log", "query.log"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(string(data), "\n"); got != n {
			t.Errorf("%s has %d lines, want %d", name, got, n)
		}
	}
	s := l.Stats()
	if s.General.Dropped != 0 || len(s.Destinations) != 2 || s.Destinations[0].Destination != DestFile ||
		s.Destinations[0].Written != 2*n || s.Destinations[1].Written != n {
		t.Errorf("Stats() = %+v", s)
	}

	// Records after Shutdown are discarded and counted; a second Shutdown is harmless.
	l.Info("late")
	l.Security(LevelInfo, "late")
	if s := l.Stats(); s.General.Dropped != 1 || s.Security.Dropped != 1 {
		t.Errorf("late records: %+v", s)
	}
	shutdown(t, l, waitTimeout)
}

// TestShutdownDeadline checks that Shutdown returns at the deadline with a stuck
// destination, and that the records left, the one in the blocked write included, are
// counted as dropped before it returns; the write that ends later changes nothing.
func TestShutdownDeadline(t *testing.T) {
	stuck := newBlockingWriter()
	l, err := New(Options{Service: []Destination{DestStdout}, Stdout: stuck})
	if err != nil {
		t.Fatal(err)
	}
	// The first record blocks the destination in its flush; the others wait in the
	// output queue.
	l.Info("blocks")
	<-stuck.entered
	for range 99 {
		l.Info("waiting")
	}
	waitFor(t, func() bool { return l.Stats().Destinations[0].Len == 99 })
	// Shutdown returning at all, with the destination still stuck, is the proof; the
	// time is only logged.
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := l.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Shutdown = %v, want deadline exceeded", err)
	}
	t.Logf("Shutdown returned after %v", time.Since(start))
	s := l.Stats().Destinations[0]
	if s.Written != 0 || s.Dropped != 100 || s.Len != 0 {
		t.Errorf("stats = %+v, want 100 dropped and an empty queue", s)
	}
	close(stuck.release)
	o := l.outputs[0]
	select {
	case <-o.done:
	case <-time.After(waitTimeout):
		t.Fatal("output did not finish")
	}
	if after := l.Stats().Destinations[0]; after != s {
		t.Errorf("stats changed after Shutdown returned: %+v, then %+v", s, after)
	}
}

// TestShutdownDeadlineBeforeDispatch covers a context that has already ended.
func TestShutdownDeadlineBeforeDispatch(t *testing.T) {
	l, err := New(Options{Service: []Destination{DestStdout}, Stdout: newCollector(), holdGeneral: make(chan struct{})})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// The dispatcher may or may not finish before the canceled context is seen; a later
	// call returns the same result.
	first := l.Shutdown(ctx)
	if first != nil && !errors.Is(first, context.Canceled) {
		t.Errorf("Shutdown = %v", first)
	}
	if err := l.Shutdown(context.Background()); err != first { //nolint:errorlint // the very same error is expected
		t.Errorf("later Shutdown = %v, want %v", err, first)
	}
}

// TestSecurityNotLostWhenGeneralQueueIsFull fills the general queue, then the general
// part of a stuck destination, and checks that every security record is written.
func TestSecurityNotLostWhenGeneralQueueIsFull(t *testing.T) {
	for _, hold := range []bool{true, false} {
		name := "general queue full"
		if !hold {
			name = "output queue full"
		}
		t.Run(name, func(t *testing.T) {
			stuck := newBlockingWriter()
			opts := Options{
				Service:         []Destination{DestStdout},
				Stdout:          stuck,
				GeneralCapacity: 256,
				OutputCapacity:  256,
			}
			if hold {
				opts.holdGeneral = make(chan struct{})
			}
			l, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			const flood, security = 50000, 1000
			var wg sync.WaitGroup
			for g := range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range flood / 4 {
						l.Info("query flood", Int("g", g), Int("i", i))
					}
				}()
			}
			for i := range security {
				l.Security(LevelWarn, "login failed", Int("i", i))
			}
			wg.Wait()
			if hold {
				if s := l.Stats(); s.General.Dropped == 0 {
					t.Errorf("general queue did not fill: %+v", s.General)
				}
				close(opts.holdGeneral)
			}
			close(stuck.release)
			shutdown(t, l, waitTimeout)

			seen := map[float64]bool{}
			var general uint64
			for _, line := range stuck.w.Lines() {
				m := decode(t, line)
				if m["type"] == "security" {
					i, _ := m["i"].(float64)
					seen[i] = true
				} else {
					general++
				}
			}
			s := l.Stats()
			if len(seen) != security {
				t.Errorf("security records written: %d, want %d; stats %+v", len(seen), security, s)
			}
			if s.Security.Dropped != 0 {
				t.Errorf("security queue dropped %d", s.Security.Dropped)
			}
			if lost := s.General.Dropped + s.Destinations[0].Dropped; lost == 0 || general+lost != flood {
				t.Errorf("general written %d + lost %d, want %d with some lost", general, lost, flood)
			}
		})
	}
}

func TestStatsLastError(t *testing.T) {
	dir := shortTempDir(t)
	l := mustNew(t, Options{
		Service: []Destination{DestSyslog},
		Syslog:  SyslogOptions{Path: filepath.Join(dir, "missing.sock")},
	})
	l.Info("lost")
	shutdown(t, l, waitTimeout)
	s := l.Stats().Destinations[0]
	if s.Failed != 1 || s.Written != 0 || !strings.Contains(s.LastError, "no local syslog socket") {
		t.Errorf("stats = %+v", s)
	}
}
