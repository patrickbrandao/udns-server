//go:build linux || darwin

package log

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Bounds of TestLogNeverBlocks. A blocking write would hang until waitTimeout; these
// bounds are far above the measured values (see the test log) and only catch writes
// that wait for a destination.
const (
	maxFloodTime   = 10 * time.Second
	maxCallLatency = time.Second
)

// TestLogNeverBlocks floods the logger while one destination at a time is stuck, and
// measures how long writing to the queues takes.
func TestLogNeverBlocks(t *testing.T) {
	tests := map[Destination]func(t *testing.T, opts *Options) (release func()){
		DestStdout:       stuckStdout,
		DestFile:         stuckFile,
		DestSyslog:       stuckLocalSyslog,
		DestSyslogRemote: stuckRemoteSyslog,
	}
	for _, d := range destinations {
		t.Run(string(d), func(t *testing.T) {
			// Smaller queues than the defaults keep the drain short under the race
			// detector; writing to the queue does not depend on their size.
			opts := Options{Service: []Destination{d}, GeneralCapacity: 4096, OutputCapacity: 1024}
			release := tests[d](t, &opts)
			l, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			flood(t, l)
			// Once the destination recovers, the queues drain within FlushTimeout.
			release()
			ctx, cancel := contextWithTimeout(FlushTimeout)
			defer cancel()
			if err := l.Shutdown(ctx); err != nil {
				t.Errorf("Shutdown after the destination recovered: %v", err)
			}
		})
	}
}

func flood(t *testing.T, l *Logger) {
	t.Helper()
	const writers, perWriter = 4, 50000
	payload := strings.Repeat("x", 256)
	var maxLatency atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for g := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perWriter {
				t0 := time.Now()
				if i%100 == 0 {
					l.Security(LevelWarn, "login failed", Int("g", g), Int("i", i))
				} else {
					l.Info("flood", String("data", payload), Int("g", g), Int("i", i))
				}
				if d := int64(time.Since(t0)); d > maxLatency.Load() {
					maxLatency.Store(d) // approximate under contention; enough for a bound
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(waitTimeout):
		t.Fatal("writing to the queue blocked")
	}
	total := time.Since(start)
	n := writers * perWriter
	s := l.Stats()
	dest := s.Destinations[0]
	t.Logf("%d records in %v (%v per record, wall clock, %d writers); slowest call %v; "+
		"dropped: general %d, security %d, destination %d; failed %d; written %d",
		n, total, total/time.Duration(n), writers, time.Duration(maxLatency.Load()),
		s.General.Dropped, s.Security.Dropped, dest.Dropped, dest.Failed, dest.Written)
	if total > maxFloodTime {
		t.Errorf("flood took %v, more than %v", total, maxFloodTime)
	}
	if d := time.Duration(maxLatency.Load()); d > maxCallLatency {
		t.Errorf("slowest call took %v, more than %v", d, maxCallLatency)
	}
	if s.General.Dropped+dest.Dropped+dest.Failed == 0 {
		t.Error("no record was dropped with a stuck destination")
	}
}

func stuckStdout(t *testing.T, opts *Options) func() {
	w := newBlockingWriter()
	opts.Stdout = w
	return func() { close(w.release) }
}

// stuckFile makes service.log a FIFO without a reader: opening it blocks.
func stuckFile(t *testing.T, opts *Options) func() {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.log")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	opts.File = FileOptions{Dir: dir}
	return func() {
		// Opening the reader completes the writer's blocked open; the copy ends when
		// Shutdown closes the writer.
		go func() {
			r, err := os.Open(path) // #nosec G304 -- test FIFO in a temporary folder
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, r)
			_ = r.Close()
		}()
	}
}

// stuckLocalSyslog is a datagram socket that nobody reads.
func stuckLocalSyslog(t *testing.T, opts *Options) func() {
	path := filepath.Join(shortTempDir(t), "log.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	opts.Syslog = SyslogOptions{Path: path}
	return func() { _ = conn.Close() }
}

// stuckRemoteSyslog is a TCP server that accepts and never reads.
func stuckRemoteSyslog(t *testing.T, opts *Options) func() {
	ln, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	opts.Remote = RemoteOptions{Address: "tcp://" + ln.Addr().String()}
	return func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	}
}
