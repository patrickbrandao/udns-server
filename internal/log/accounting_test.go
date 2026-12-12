package log

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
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

// TestReceivedCountsLast checks that an output counts a record as received only once the
// record is in the queue or counted as dropped. The tests that fill a queue wait for that
// count and then read the queue: with the count first, TestOutputQueuesHoldTheirCapacity
// now and then found the last record missing on a loaded machine (task 061).
func TestReceivedCountsLast(t *testing.T) {
	r := newRecord(TypeQuery, LevelInfo, time.Unix(0, 0), "query")
	const records = 50000
	for _, tt := range []struct {
		name   string
		limits partLimits
	}{
		{"no room in records", partLimits{general: 0, generalMem: 1 << 20}},
		{"no room in memory", partLimits{general: 1, generalMem: 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var o *output
			released := 0
			o = newOutput(DestStdout, newWriterSink(io.Discard), tt.limits, 0, func(*record) {
				released++
				if n, d := o.received.Load(), o.dropped.Load(); n != 0 || d != 1 {
					t.Errorf("record released with %d received and %d dropped, want 0 and 1", n, d)
				}
			})
			o.enqueue(r, false)
			if n := o.received.Load(); n != 1 || released != 1 {
				t.Errorf("%d received, %d released, want 1 and 1", n, released)
			}
		})
	}
	t.Run("queued", func(t *testing.T) {
		// Nothing takes the records from the queue, so it never holds fewer than received.
		o := newOutput(DestStdout, newWriterSink(io.Discard), partLimits{general: records, generalMem: 1 << 40}, 0, func(*record) {})
		go func() {
			for range records {
				o.enqueue(r, false)
			}
		}()
		for n := uint64(0); n < records; {
			n = o.received.Load()
			if queued := uint64(len(o.gen.ch)); queued < n {
				t.Fatalf("%d records received, only %d in the queue", n, queued)
			}
			runtime.Gosched()
		}
	})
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

// TestCloseEndsBrokenLine checks that a line cut by a failed write of the standard
// output is ended on close too, when no record follows, and through Shutdown.
func TestCloseEndsBrokenLine(t *testing.T) {
	r := newRecord(TypeService, LevelInfo, time.Unix(0, 0), "one")
	w := &failingWriter{limit: 5}
	s := newWriterSink(w)
	c := &counter{}
	s.setCounter(c)
	_ = s.write(r)
	if err := s.flush(); err == nil || !s.broken {
		t.Fatalf("flush = %v, broken %v", err, s.broken)
	}
	w.limit = 1 << 20
	if err := s.close(); err != nil || w.String() != string(r.buf[:5])+"\n" || s.broken {
		t.Errorf("close = %v, output %q", err, w.String())
	}
	// The newline itself may fail: close reports it.
	s.broken = true
	w.limit = 0
	if err := s.close(); err == nil {
		t.Error("close succeeded")
	}

	// Through the logger: the last record is cut, and the output still ends a line.
	w = &failingWriter{limit: 10}
	l, err := New(Options{Service: []Destination{DestStdout}, Stdout: w})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("cut")
	waitState(t, func() bool { return l.Stats().Destinations[0].Failed == 1 })
	w.mu.Lock()
	w.limit = 1 << 20
	w.mu.Unlock()
	shutdown(t, l, waitTimeout)
	if out := w.String(); len(out) != 11 || !strings.HasSuffix(out, "\n") {
		t.Errorf("output %q", out)
	}
}

// scriptedWriter takes, on its n-th write, at most limits[n] bytes, and fails the write
// it cuts; writes past the script are taken whole.
type scriptedWriter struct {
	limits []int
	calls  int
	data   []byte
}

func (w *scriptedWriter) Write(p []byte) (int, error) {
	n := len(p)
	if w.calls < len(w.limits) {
		n = min(n, w.limits[w.calls])
	}
	w.calls++
	w.data = append(w.data, p[:n]...)
	if n < len(p) {
		return n, errors.New("broken pipe")
	}
	return n, nil
}

// TestCloseEndsLineCutByItsOwnWrite cuts the write made by close itself: close still
// ends the line, returns the error of the write, and counts the record as failed. When
// the line break fails too, close returns the first error.
func TestCloseEndsLineCutByItsOwnWrite(t *testing.T) {
	r := newRecord(TypeService, LevelInfo, time.Unix(0, 0), "one")
	for _, c := range []struct {
		name   string
		limits []int
		output string
		broken bool
	}{
		{"line break written", []int{5}, string(r.buf[:5]) + "\n", false},
		{"line break fails", []int{5, 0}, string(r.buf[:5]), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &scriptedWriter{limits: c.limits}
			s := newWriterSink(w)
			cnt := &counter{}
			s.setCounter(cnt)
			if err := s.write(r); err != nil {
				t.Fatal(err)
			}
			err := s.close()
			if err == nil || err.Error() != "broken pipe" || string(w.data) != c.output || s.broken != c.broken {
				t.Errorf("close = %v, output %q, broken %v", err, w.data, s.broken)
			}
			if cnt.failed.Load() != 1 || cnt.written.Load() != 0 {
				t.Errorf("written %d, failed %d", cnt.written.Load(), cnt.failed.Load())
			}
		})
	}
}

// TestFileOnFullDevice writes to a file that is /dev/full: every record fails. A log
// file is never a link (D-0053), so the device is opened in place of the active file by
// the hook of the file destination, each time the destination opens it.
func TestFileOnFullDevice(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full on this system")
	}
	dir := t.TempDir()
	l, err := New(Options{Service: []Destination{DestFile}, File: FileOptions{Dir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	// No record was logged yet: the output goroutine does not use the sink before the
	// first record, which reaches it through the queues.
	fs, _ := l.outputs[0].sink.(*fileSink)
	fs.closeActive(&fs.files[0])
	fs.openFile = func(string, int) (*os.File, error) { return os.OpenFile("/dev/full", os.O_WRONLY, 0) }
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
	first := l.Shutdown(ctx)
	if first != nil && !errors.Is(first, context.Canceled) {
		t.Errorf("Shutdown = %v", first)
	}
	waitFinished(t, l)
	s := l.Stats()
	checkBalance(t, s, n-s.General.Dropped)
	data, err := os.ReadFile(filepath.Join(dir, "service.log"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	checkWrittenLines(t, l, lineCount(data), s.Destinations[0])
	checkWrittenLines(t, l, uint64(len(out.Lines())), s.Destinations[1])
	fs, _ := l.outputs[0].sink.(*fileSink)
	for _, a := range fs.files {
		if a.f != nil {
			t.Errorf("%s.log left open", a.base)
		}
	}
	// Later calls return at once, with the error of the first: nil when it did not give
	// up.
	if err := l.Shutdown(context.Background()); err != first { //nolint:errorlint // the very same error is expected
		t.Errorf("later Shutdown = %v, want %v", err, first)
	}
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
		syslogTimeout: waitTimeout,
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
	// The counts are final as soon as Shutdown returns.
	s := l.Stats()
	checkBalance(t, s, attempts.Load()-s.General.Dropped-s.Security.Dropped)
	close(stuck.release)
	waitFinished(t, l)
	checkSameCounts(t, s, l.Stats())
	t.Logf("%d records; entry queues dropped %d and %d; %+v", attempts.Load(), s.General.Dropped, s.Security.Dropped, s.Destinations)
}

// checkWrittenLines checks that a destination holds the lines it counted as written.
// When Shutdown gave up while a write of the destination was still running, such as on a loaded
// machine, the records of that write were counted as dropped, and some of them may
// have reached the destination afterwards.
func checkWrittenLines(t *testing.T, l *Logger, lines uint64, d DestinationStats) {
	t.Helper()
	inexact := false
	for _, o := range l.outputs {
		if o.dest == d.Destination {
			o.mu.Lock()
			inexact = o.settledBusy
			o.mu.Unlock()
		}
	}
	if lines == d.Written || inexact && lines > d.Written && lines <= d.Written+d.Dropped {
		return
	}
	t.Errorf("%s: %d lines, %d written (%d dropped; Shutdown found a write running: %v)",
		d.Destination, lines, d.Written, d.Dropped, inexact)
}

// checkSameCounts checks that the counts did not change after Shutdown returned.
func checkSameCounts(t *testing.T, before, after Stats) {
	t.Helper()
	if before.General.Dropped != after.General.Dropped || before.Security.Dropped != after.Security.Dropped {
		t.Errorf("entry queues changed after Shutdown returned: %+v %+v, then %+v %+v",
			before.General, before.Security, after.General, after.Security)
	}
	for i, d := range before.Destinations {
		a := after.Destinations[i]
		if d.Written != a.Written || d.Dropped != a.Dropped || d.Failed != a.Failed {
			t.Errorf("%s changed after Shutdown returned: %+v, then %+v", d.Destination, d, a)
		}
	}
}

// TestShutdownGivingUpCountsAbandonedRecords stops with a stuck standard output and
// records left in every place: the entry queue, the output queue, the buffer and the
// blocked write. When Shutdown returns, every record is written, dropped or failed,
// and the queues are empty; nothing changes when the destination recovers later.
func TestShutdownGivingUpCountsAbandonedRecords(t *testing.T) {
	for _, hold := range []bool{false, true} {
		name := "output queue"
		if hold {
			name = "entry queue"
		}
		t.Run(name, func(t *testing.T) {
			stuck := newBlockingWriter()
			dir := t.TempDir()
			opts := Options{Service: []Destination{DestStdout, DestFile}, Stdout: stuck, File: FileOptions{Dir: dir}}
			if hold {
				opts.holdGeneral = make(chan struct{})
			}
			l, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			const n = 500
			if !hold {
				l.Info("blocks")
				<-stuck.entered
			}
			for i := range n - 1 {
				l.Info("waiting", Int("i", i))
			}
			if hold {
				l.Info("last")
				if s := l.Stats(); s.General.Len != n {
					t.Fatalf("entry queue holds %d records, want %d", s.General.Len, n)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			if err := l.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Shutdown = %v", err)
			}
			s := l.Stats()
			if s.General.Len != 0 || s.General.Dropped != 0 {
				t.Errorf("entry queue %+v", s.General)
			}
			checkBalance(t, s, n)
			if out := s.Destinations[1]; out.Dropped == 0 || out.Written != 0 {
				t.Errorf("stuck output: %+v", out)
			}
			close(stuck.release)
			waitFinished(t, l)
			after := l.Stats()
			checkSameCounts(t, s, after)
			// The file destination wrote only what it counted.
			data, err := os.ReadFile(filepath.Join(dir, "service.log"))
			if err != nil {
				t.Fatal(err)
			}
			checkWrittenLines(t, l, lineCount(data), after.Destinations[0])
			t.Logf("%+v", after.Destinations)
		})
	}
}

// slowWriter sleeps a random time before each write; the times come from a seeded
// source, so that a failure can be repeated.
type slowWriter struct {
	mu  sync.Mutex
	rng *rand.Rand
	n   atomic.Uint64
}

func (w *slowWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	d := time.Duration(w.rng.IntN(3000)) * time.Microsecond
	w.mu.Unlock()
	time.Sleep(d)
	w.n.Add(lineCount(p))
	return len(p), nil
}

// TestShutdownGivingUpRandomTimes logs from several goroutines into a slow destination
// and a file, and gives up at random times: the counts balance when Shutdown returns,
// and never change afterwards. The seed is logged.
func TestShutdownGivingUpRandomTimes(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // test timing, repeatable from the logged seed
	for it := range 20 {
		out := &slowWriter{rng: rand.New(rand.NewPCG(rng.Uint64(), 0))} //nolint:gosec // as above
		dir := t.TempDir()
		l, err := New(Options{
			Service: []Destination{DestStdout, DestFile}, Query: []Destination{DestFile, DestStdout},
			Stdout: out, File: FileOptions{Dir: dir},
			GeneralCapacity: 2048, OutputCapacity: 512,
		})
		if err != nil {
			t.Fatal(err)
		}
		var attempts atomic.Uint64
		var wg sync.WaitGroup
		stop := make(chan struct{})
		for g := range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; ; i++ {
					select {
					case <-stop:
						return
					default:
					}
					switch {
					case g == 0 && i%8 == 0:
						l.Security(LevelWarn, "login failed", Int("i", i))
					case g%2 == 0:
						l.Info("service", Int("i", i))
					default:
						l.Log(TypeQuery, LevelInfo, "query", Int("i", i))
					}
					attempts.Add(1)
					if i%256 == 0 {
						runtime.Gosched()
					}
				}
			}()
		}
		time.Sleep(time.Duration(rng.IntN(20)) * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(rng.IntN(20))*time.Millisecond)
		err = l.Shutdown(ctx)
		cancel()
		s := l.Stats()
		close(stop)
		wg.Wait()
		// Records logged after Shutdown are counted by the entry queues only.
		final := l.Stats()
		routed := attempts.Load() - final.General.Dropped - final.Security.Dropped
		checkBalance(t, s, routed)
		waitFinished(t, l)
		checkSameCounts(t, final, l.Stats())
		data, rerr := os.ReadFile(filepath.Join(dir, "service.log"))
		qdata, qerr := os.ReadFile(filepath.Join(dir, "query.log"))
		if rerr != nil || qerr != nil {
			t.Fatal(rerr, qerr)
		}
		checkWrittenLines(t, l, lineCount(data)+lineCount(qdata), final.Destinations[0])
		if t.Failed() {
			t.Fatalf("iteration %d (Shutdown = %v): %+v", it, err, final)
		}
	}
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

// TestShutdownAfterGivingUpReturnsSameError checks that once a Shutdown gave up, a later
// call returns the same error, since records were discarded: after the destination
// recovered and the logger finished, and at once while the destination is still stuck.
func TestShutdownAfterGivingUpReturnsSameError(t *testing.T) {
	for _, recovered := range []bool{true, false} {
		name := "while the destination is stuck"
		if recovered {
			name = "after the destination recovered"
		}
		t.Run(name, func(t *testing.T) {
			stuck := newBlockingWriter()
			l, err := New(Options{Service: []Destination{DestStdout}, Stdout: stuck})
			if err != nil {
				t.Fatal(err)
			}
			defer close(stuck.release)
			l.Info("blocks")
			<-stuck.entered
			l.Info("waiting")
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			first := l.Shutdown(ctx)
			if !errors.Is(first, context.DeadlineExceeded) {
				t.Fatalf("Shutdown = %v", first)
			}
			s := l.Stats()
			if recovered {
				stuck.release <- struct{}{} // lets the blocked write end
				waitFinished(t, l)
			}
			done := make(chan error, 1)
			go func() { done <- l.Shutdown(context.Background()) }()
			select {
			case err := <-done:
				if err != first { //nolint:errorlint // the very same error is expected
					t.Errorf("later Shutdown = %v, want %v", err, first)
				}
			case <-time.After(waitTimeout):
				t.Fatal("a later Shutdown waited for the stuck destination")
			}
			checkSameCounts(t, s, l.Stats())
			checkBalance(t, s, 2)
		})
	}
}

// TestShutdownConcurrentGivingUp calls Shutdown from several goroutines at once, with
// different deadlines, one without any, while the destination is stuck: every call
// returns, with the error of the first that gave up, and the counts are final.
func TestShutdownConcurrentGivingUp(t *testing.T) {
	stuck := newBlockingWriter()
	l, err := New(Options{Service: []Destination{DestStdout}, Stdout: stuck})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("blocks")
	<-stuck.entered
	const n = 100
	for i := range n - 1 {
		l.Info("waiting", Int("i", i))
	}
	deadlines := []time.Duration{10 * time.Millisecond, 30 * time.Millisecond, 100 * time.Millisecond, time.Second, time.Hour, 0}
	errs := make(chan error, len(deadlines))
	for _, d := range deadlines {
		go func() {
			ctx, cancel := context.Background(), context.CancelFunc(func() {})
			if d > 0 {
				ctx, cancel = context.WithTimeout(ctx, d)
			}
			defer cancel()
			errs <- l.Shutdown(ctx)
		}()
	}
	var got []error
	for range deadlines {
		select {
		case err := <-errs:
			got = append(got, err)
		case <-time.After(waitTimeout):
			t.Fatalf("%d of %d calls returned: %v", len(got), len(deadlines), got)
		}
	}
	for _, err := range got {
		if err != got[0] || !errors.Is(err, context.DeadlineExceeded) { //nolint:errorlint // the very same error is expected
			t.Errorf("Shutdown errors = %v", got)
			break
		}
	}
	s := l.Stats()
	checkBalance(t, s, n)
	close(stuck.release)
	waitFinished(t, l)
	checkSameCounts(t, s, l.Stats())
}
