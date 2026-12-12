package log

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// failingWriter writes at most limit bytes of each write, and fails the writes it cuts.
type failingWriter struct {
	limit int
	mu    sync.Mutex
	data  []byte
}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := min(len(p), w.limit)
	w.data = append(w.data, p[:n]...)
	if n < len(p) {
		return n, errors.New("broken pipe")
	}
	return n, nil
}

func (w *failingWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(w.data)
}

// waitFinished waits until every goroutine of the logger has ended, after a Shutdown
// that returned early.
func waitFinished(t *testing.T, l *Logger) {
	t.Helper()
	select {
	case <-l.finished:
	case <-time.After(waitTimeout):
		t.Fatal("the logger did not finish")
	}
}

// checkBalance checks that every record handed to each destination was written,
// dropped or failed. routed is the number of records handed to every destination.
func checkBalance(t *testing.T, s Stats, routed uint64) {
	t.Helper()
	for _, d := range s.Destinations {
		if got := d.Written + d.Dropped + d.Failed; got != routed || d.Len != 0 {
			t.Errorf("%s: written %d + dropped %d + failed %d = %d, want %d (%d left in the queue)",
				d.Destination, d.Written, d.Dropped, d.Failed, got, routed, d.Len)
		}
	}
}

// TestWriteErrorsCountAsFailed checks that a record lost by a failed write of the
// standard output buffer counts as failed, not written.
func TestWriteErrorsCountAsFailed(t *testing.T) {
	w := &failingWriter{}
	l, err := New(Options{Service: []Destination{DestStdout}, Stdout: w})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		l.Info("lost", Int("i", i))
	}
	shutdown(t, l, waitTimeout)
	s := l.Stats().Destinations[0]
	if s.Written != 0 || s.Failed != 100 || s.LastError != "broken pipe" {
		t.Errorf("stats = %+v, want 100 failed", s)
	}
}

// TestPartialWriteCountsCompleteLines checks a write that stops inside a line: the
// complete lines count as written, and the next write starts on a new line.
func TestPartialWriteCountsCompleteLines(t *testing.T) {
	r1 := newRecord(TypeService, LevelInfo, time.Unix(0, 0), "one")
	r2 := newRecord(TypeService, LevelInfo, time.Unix(0, 0), "two")
	w := &failingWriter{limit: len(r1.buf) + 1 + 5}
	s := newWriterSink(w)
	c := &counter{}
	s.setCounter(c)
	for _, r := range []*record{r1, r2} {
		if err := s.write(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.flush(); err == nil {
		t.Fatal("flush succeeded")
	}
	if c.written.Load() != 1 || c.failed.Load() != 1 || !s.broken {
		t.Fatalf("written %d failed %d broken %v", c.written.Load(), c.failed.Load(), s.broken)
	}
	// The next flush ends the cut line first.
	w.limit = 1 << 20
	_ = s.write(r1)
	_ = s.flush()
	lines := strings.Split(w.String(), "\n")
	if len(lines) != 4 || lines[0] != string(r1.buf) || lines[1] != string(r2.buf[:5]) ||
		lines[2] != string(r1.buf) || lines[3] != "" {
		t.Errorf("output = %q", w.String())
	}
	// The newline itself may fail: the buffered records are lost and counted.
	s.broken = true
	w.limit = 0
	_ = s.write(r2)
	if err := s.flush(); err == nil || c.failed.Load() != 2 {
		t.Errorf("flush = %v, failed %d", err, c.failed.Load())
	}
	// A record larger than the buffer is written in a call of its own.
	big := newRecord(TypeService, LevelInfo, time.Unix(0, 0), strings.Repeat("b", writeBufferSize))
	w.limit = 1 << 20
	s.broken = false
	_ = s.write(r1)
	if err := s.write(big); err != nil || len(s.buf) != 0 {
		t.Errorf("write of a large record: %v, %d bytes buffered", err, len(s.buf))
	}
}

// TestFileOnFullDevice writes to a file that is /dev/full: every record fails.
func TestFileOnFullDevice(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full on this system")
	}
	dir := t.TempDir()
	if err := os.Symlink("/dev/full", filepath.Join(dir, "service.log")); err != nil {
		t.Fatal(err)
	}
	l, err := New(Options{Service: []Destination{DestFile}, File: FileOptions{Dir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		l.Info("lost", Int("i", i))
	}
	shutdown(t, l, waitTimeout)
	if s := l.Stats().Destinations[0]; s.Written != 0 || s.Failed != 100 {
		t.Errorf("stats = %+v, want 100 failed", s)
	}
}

// TestFileShortWriteLeavesNoPartialLine simulates a disk that fills in the middle of a
// buffer: the cut line is removed from the file, the complete lines count as written
// and the others as failed.
func TestFileShortWriteLeavesNoPartialLine(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	s, errs := newTestFileSink(t, dir, 0, 0, clock)
	c := &counter{onError: func(err error) { *errs = append(*errs, err) }}
	s.setCounter(c)
	writeAt(t, s, clock, TypeService, "kept before")
	var records []*record
	for i := range 3 {
		r := newRecord(TypeService, LevelInfo, clock.Now(), "buffered", Int("i", i))
		records = append(records, r)
		if err := s.write(r); err != nil {
			t.Fatal(err)
		}
	}
	a := &s.files[0]
	// The first record and part of the second reach the disk; then the disk is full.
	n := len(records[0].buf) + 1 + 10
	if _, err := a.f.Write(a.buf[:n]); err != nil {
		t.Fatal(err)
	}
	full := errors.New("no space left on device")
	if err := s.lose(a, n, full); !errors.Is(err, full) {
		t.Fatalf("lose = %v", err)
	}
	if c.written.Load() != 2 || c.failed.Load() != 2 || a.f != nil {
		t.Errorf("written %d, failed %d, file open %v", c.written.Load(), c.failed.Load(), a.f != nil)
	}
	data, err := os.ReadFile(filepath.Join(dir, "service.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 || !strings.HasSuffix(string(data), "\n") || lines[1] != string(records[0].buf) {
		t.Errorf("file = %q", data)
	}
	if _, total := dirFiles(t, dir); total != s.total || total != a.size {
		t.Errorf("on disk %d, tracked %d and %d", total, s.total, a.size)
	}
	// Writing goes on in the same file.
	writeAt(t, s, clock, TypeService, "after")
	if _, total := dirFiles(t, dir); total != s.total {
		t.Errorf("on disk %d, tracked %d", total, s.total)
	}
}

// TestLogDuringShutdownIsCounted logs from many goroutines while Shutdown runs: every
// record is written or counted as dropped, and none is left in a queue.
func TestLogDuringShutdownIsCounted(t *testing.T) {
	for it := range 20 {
		out := &lineCounter{}
		// Small queues keep each iteration short; the race is the same.
		l, err := New(Options{
			Service: []Destination{DestStdout}, Stdout: out,
			GeneralCapacity: 512, SecurityCapacity: 128, OutputCapacity: 256,
		})
		if err != nil {
			t.Fatal(err)
		}
		var attempts atomic.Uint64
		var started, wg sync.WaitGroup
		stop := make(chan struct{})
		for g := range 8 {
			started.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; ; i++ {
					if i == 100 {
						started.Done()
					}
					select {
					case <-stop:
						if i < 100 {
							started.Done()
						}
						return
					default:
					}
					if i%64 == 0 {
						runtime.Gosched() // let Shutdown run while the writers go on
					}
					if g%2 == 0 {
						l.Security(LevelInfo, "s")
					} else {
						l.Info("r")
					}
					attempts.Add(1)
				}
			}()
		}
		started.Wait()
		shutdown(t, l, waitTimeout)
		close(stop)
		wg.Wait()
		s := l.Stats()
		d := s.Destinations[0]
		lines := out.n.Load()
		if s.General.Len+s.Security.Len != 0 || d.Written != lines {
			t.Fatalf("iteration %d: %d records left in the entry queues; %d lines, %d written",
				it, s.General.Len+s.Security.Len, lines, d.Written)
		}
		checkBalance(t, s, attempts.Load()-s.General.Dropped-s.Security.Dropped)
	}
}

// TestShutdownExpiredContextStillCloses calls Shutdown with a context that has already
// ended: the destinations are still flushed and closed, and no goroutine is left.
func TestShutdownExpiredContextStillCloses(t *testing.T) {
	before := runtime.NumGoroutine()
	dir := t.TempDir()
	out := newCollector()
	l, err := New(Options{Service: []Destination{DestFile, DestStdout}, Stdout: out, File: FileOptions{Dir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	const n = 1000
	for i := range n {
		l.Info("x", Int("i", i))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Shutdown(ctx); err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("Shutdown = %v", err)
	}
	waitFinished(t, l)
	s := l.Stats()
	checkBalance(t, s, n-s.General.Dropped)
	data, err := os.ReadFile(filepath.Join(dir, "service.log"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if got := lineCount(data); got != s.Destinations[0].Written {
		t.Errorf("%d lines in service.log, %d written", got, s.Destinations[0].Written)
	}
	if got := uint64(len(out.Lines())); got != s.Destinations[1].Written {
		t.Errorf("%d lines in stdout, %d written", got, s.Destinations[1].Written)
	}
	fs, _ := l.outputs[0].sink.(*fileSink)
	for _, a := range fs.files {
		if a.f != nil {
			t.Errorf("%s.log left open", a.base)
		}
	}
	// Later calls return at once.
	shutdown(t, l, waitTimeout)
	waitFor(t, func() bool { return runtime.NumGoroutine() <= before })
}

// TestBalanceWithEveryDestination floods every destination at once, one of them stuck,
// and shuts down with a short deadline: for each destination, the records handed to
// it are written, dropped or failed.
func TestBalanceWithEveryDestination(t *testing.T) {
	pc, err := listenConfig.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go drainPackets(pc)
	path := filepath.Join(shortTempDir(t), "log.sock")
	local, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = local.Close() }()
	go drainPackets(local)
	stuck := newBlockingWriter()
	all := []Destination{DestFile, DestSyslog, DestSyslogRemote, DestStdout}
	l, err := New(Options{
		Service: all, Query: all, Debug: all,
		File:            FileOptions{Dir: t.TempDir(), MaxSize: 1 << 20},
		Syslog:          SyslogOptions{Path: path},
		Remote:          RemoteOptions{Address: "udp://" + pc.LocalAddr().String()},
		Stdout:          stuck,
		GeneralCapacity: 1024, OutputCapacity: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Uint64
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 5000 {
				switch i % 4 {
				case 0:
					l.Security(LevelWarn, "login failed", Int("g", g))
				case 1:
					l.Log(TypeQuery, LevelInfo, "query", Int("i", i))
				case 2:
					l.Log(TypeDebug, LevelDebug, "debug", String("data", strings.Repeat("d", 3000)))
				default:
					l.Info("service", Int("i", i))
				}
				attempts.Add(1)
			}
		}()
	}
	wg.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := l.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Shutdown with a stuck destination = %v", err)
	}
	close(stuck.release)
	waitFinished(t, l)
	s := l.Stats()
	checkBalance(t, s, attempts.Load()-s.General.Dropped-s.Security.Dropped)
	t.Logf("%d records; entry queues dropped %d and %d; %+v", attempts.Load(), s.General.Dropped, s.Security.Dropped, s.Destinations)
}

// lineCounter counts the lines written to it.
type lineCounter struct{ n atomic.Uint64 }

func (c *lineCounter) Write(p []byte) (int, error) {
	c.n.Add(lineCount(p))
	return len(p), nil
}

// lineCount counts the line breaks in b.
func lineCount(b []byte) uint64 {
	var n uint64
	for _, c := range b {
		if c == '\n' {
			n++
		}
	}
	return n
}

func drainPackets(c net.PacketConn) {
	buf := make([]byte, 1<<17)
	for {
		if _, _, err := c.ReadFrom(buf); err != nil {
			return
		}
	}
}

// TestFileDiskFull writes to a small file system until it is full, when
// UDNS_TEST_FULL_DIR names a folder in one, such as a tmpfs of 1 MiB in a container:
// no line on disk is cut, and every record is written or failed.
func TestFileDiskFull(t *testing.T) {
	dir := os.Getenv("UDNS_TEST_FULL_DIR")
	if dir == "" {
		t.Skip("UDNS_TEST_FULL_DIR not set")
	}
	l, err := New(Options{Service: []Destination{DestFile}, File: FileOptions{Dir: dir}, OutputCapacity: 1 << 16})
	if err != nil {
		t.Fatal(err)
	}
	const n = 20000
	for i := range n {
		l.Info("rec", Int("i", i), String("pad", strings.Repeat("p", 400)))
		if i%500 == 0 {
			waitFor(t, func() bool { return l.Stats().Destinations[0].Len == 0 })
		}
	}
	shutdown(t, l, waitTimeout)
	var lines uint64
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := root.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > 0 && data[len(data)-1] != '\n' {
			t.Errorf("%s ends inside a line", e.Name())
		}
		for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
			if line != "" {
				decode(t, line)
				lines++
			}
		}
	}
	s := l.Stats()
	d := s.Destinations[0]
	t.Logf("%d records, %d lines on disk, stats %+v", n, lines, d)
	if d.Failed == 0 || lines != d.Written {
		t.Errorf("%d lines on disk, stats %+v", lines, d)
	}
	checkBalance(t, s, n-s.General.Dropped)
}
