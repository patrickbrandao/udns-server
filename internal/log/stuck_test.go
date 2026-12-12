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

// TestLogNeverBlocks floods the logger while one destination at a time is stuck. The
// destination is released only after the flood ends, so a Log call that waited for it
// would never return: the flood ending is the proof, not its duration. The times are
// logged, and stateTimeout is only a safety net that turns a hang into a failure.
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
			// Once the destination recovers, the queues drain and Shutdown succeeds.
			release()
			ctx, cancel := contextWithTimeout(stateTimeout)
			defer cancel()
			if err := l.Shutdown(ctx); err != nil {
				t.Errorf("Shutdown after the destination recovered: %v", err)
			}
		})
	}
}

func flood(t *testing.T, l *Logger) {
	t.Helper()
	// Many times the capacity of the queues used by TestLogNeverBlocks (4096 and 1024
	// records), so that most records are dropped.
	const writers, perWriter = 4, 5000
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
					maxLatency.Store(d) // approximate under contention; only logged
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
	case <-time.After(stateTimeout):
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
	if s.General.Dropped+dest.Dropped+dest.Failed == 0 {
		t.Error("no record was dropped with a stuck destination")
	}
}

func stuckStdout(t *testing.T, opts *Options) func() {
	w := newBlockingWriter()
	opts.Stdout = w
	return func() { close(w.release) }
}

// stuckFile makes service.log a FIFO with a reader that does not read: writes block
// once the pipe is full. (A FIFO without a reader is accepted by New too, and the
// destination waits for the reader as for any stuck destination: see
// TestNewAcceptsFIFOWithoutReader. A symbolic link in place of the file stops the start
// instead: see TestNewRefusesSymlinkLogFile.)
func stuckFile(t *testing.T, opts *Options) func() {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.log")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	// Opening the reader without O_NONBLOCK would wait for a writer; it is made
	// blocking again for the plain reads of the release.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.SetNonblock(fd, false); err != nil {
		t.Fatal(err)
	}
	r := os.NewFile(uintptr(fd), path)
	opts.File = FileOptions{Dir: dir}
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { _ = r.Close() }) })
	return func() {
		// The copy ends when Shutdown closes the writer.
		go func() {
			_, _ = io.Copy(io.Discard, r)
			once.Do(func() { _ = r.Close() })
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
