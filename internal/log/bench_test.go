package log

import (
	"flag"
	"fmt"
	"io"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"
)

// queryFields are the fields of a query record (specs/014).
func logQuery(l *Logger, src netip.Addr) {
	l.Log(TypeQuery, LevelInfo, "query",
		IP("source", src),
		Int("port", 53124),
		String("transport", "udp"),
		String("zone", "example.com."),
		String("name", "www.example.com."),
		String("qtype", "AAAA"),
		String("rcode", "NOERROR"),
		Int("size", 128),
		Duration("duration_ms", 42*time.Microsecond),
		String("view", "default"),
	)
}

func benchLogger(b *testing.B) *Logger {
	l, err := New(Options{Server: "ns1", Query: []Destination{DestStdout}, Stdout: io.Discard})
	if err != nil {
		b.Fatal(err)
	}
	// b.Context is canceled before cleanups run: use a context of its own, so that the
	// queue is drained before the next benchmark starts.
	b.Cleanup(func() {
		ctx, cancel := contextWithTimeout(waitTimeout)
		defer cancel()
		_ = l.Shutdown(ctx)
	})
	return l
}

// BenchmarkLog measures the cost for the caller of queuing a query record.
func BenchmarkLog(b *testing.B) {
	l := benchLogger(b)
	src := netip.MustParseAddr("2001:db8::53")
	b.ReportAllocs()
	for b.Loop() {
		logQuery(l, src)
	}
	reportDropped(b, l)
}

// BenchmarkLogParallel measures queuing from many goroutines, as the DNS listeners do.
func BenchmarkLogParallel(b *testing.B) {
	l := benchLogger(b)
	src := netip.MustParseAddr("192.0.2.53")
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			logQuery(l, src)
		}
	})
	reportDropped(b, l)
}

// BenchmarkLogDisabled measures a record of a type without destinations.
func BenchmarkLogDisabled(b *testing.B) {
	l := benchLogger(b)
	src := netip.MustParseAddr("192.0.2.53")
	b.ReportAllocs()
	for b.Loop() {
		l.Log(TypeDebug, LevelDebug, "debug", IP("source", src), String("name", "www.example.com."))
	}
}

func reportDropped(b *testing.B, l *Logger) {
	s := l.Stats()
	b.ReportMetric(float64(s.General.Dropped)/float64(b.N), "dropped/op")
}

// BenchmarkEncode measures the encoding done by the dispatcher.
func BenchmarkEncode(b *testing.B) {
	e := &event{time: time.Now(), level: LevelInfo, typ: TypeQuery, msg: "query", fields: []Field{
		IP("source", netip.MustParseAddr("2001:db8::53")), Int("port", 53124), String("transport", "udp"),
		String("zone", "example.com."), String("name", "www.example.com."), String("qtype", "AAAA"),
		String("rcode", "NOERROR"), Int("size", 128), Duration("duration_ms", 42*time.Microsecond),
		String("view", "default"),
	}}
	var buf []byte
	var enc encoder
	b.ReportAllocs()
	for b.Loop() {
		buf = enc.encode(buf[:0], e, "ns1", MaxRecordSize)
	}
	b.SetBytes(int64(len(buf)))
}

// BenchmarkFileWrite measures the file destination, rotation included.
func BenchmarkFileWrite(b *testing.B) {
	s, err := newFileSink(FileOptions{Dir: b.TempDir(), MaxSize: 64 << 20}, time.Now)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = s.close() }()
	r := newRecord(TypeQuery, LevelInfo, time.Now(), "query", String("name", "www.example.com."))
	b.ReportAllocs()
	b.SetBytes(int64(len(r.buf) + 1))
	for b.Loop() {
		if err := s.write(r); err != nil {
			b.Fatal(err)
		}
	}
	if err := s.flush(); err != nil {
		b.Fatal(err)
	}
}

// perfRecords is the number of records of each benchmark of queuing in TestPerformance.
// The records in flight when a benchmark starts find the pool of events empty, and each
// takes a new event and its slice of fields: at most DefaultGeneralCapacity records, two
// allocations each, that is, a third of an allocation per record with 6 × the capacity.
// With fewer records, as the time-based count of a slow machine can give, these would
// pass for allocations of Log.
const perfRecords = 6 * DefaultGeneralCapacity

// TestPerformance records the cost per event and the allocations of queuing a record,
// and of encoding it. Without the race detector, queuing allocates at most once per record,
// for the block of its texts (setTexts), which a record that is dropped does not take; the
// other paths do not allocate. TestLogAllocations counts the allocations of a record that
// is taken, exactly.
func TestPerformance(t *testing.T) {
	if testing.Short() {
		t.Skip("benchmarks skipped in short mode")
	}
	f := flag.Lookup("test.benchtime")
	old := f.Value.String()
	t.Cleanup(func() { _ = f.Value.Set(old) })
	for _, c := range []struct {
		name      string
		bench     func(*testing.B)
		records   int
		maxAllocs int64
	}{
		{"queue", BenchmarkLog, perfRecords, 1},
		{"queue parallel", BenchmarkLogParallel, perfRecords, 1},
		{"disabled type", BenchmarkLogDisabled, 1 << 20, 0},
		{"encode", BenchmarkEncode, 1 << 16, 0},
	} {
		// A fixed number of records: under the race detector, a few are enough for the
		// costs, which are only logged.
		n := c.records
		if raceEnabled {
			n = 2000
		}
		if err := f.Value.Set(fmt.Sprintf("%dx", n)); err != nil {
			t.Fatal(err)
		}
		res := testing.Benchmark(c.bench)
		t.Logf("%-14s %8d ns/event %6d allocs/event %6d B/event %5.2f dropped/event (race detector: %v)",
			c.name, res.NsPerOp(), res.AllocsPerOp(), res.AllocedBytesPerOp(), res.Extra["dropped/op"], raceEnabled)
		if !raceEnabled && res.AllocsPerOp() > c.maxAllocs {
			t.Errorf("%s: %d allocations per event, want at most %d", c.name, res.AllocsPerOp(), c.maxAllocs)
		}
	}
}

// TestLogAllocations counts the allocations of a record that the queue takes, from Log to
// the destination, in the process: one, the block of its texts (D-0053, "Textos dos
// registros de log"), or none for a record without texts. Each record is written before
// the next is logged, so that none is dropped and the pooled events and records are
// reused, as in a steady flow.
func TestLogAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("allocations are counted without the race detector")
	}
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer shutdown(t, l, waitTimeout)
	o := l.outputs[0]
	sent := uint64(0)
	logged := func(log func()) func() {
		return func() {
			log()
			sent++
			for o.received.Load() != sent || o.gen.bytes.Load() != 0 {
				runtime.Gosched()
			}
		}
	}
	src := netip.MustParseAddr("2001:db8::53")
	query := logged(func() { logQuery(l, src) })
	empty := logged(func() { l.Log(TypeQuery, LevelInfo, "", Int("", 1)) })
	// A record of more than 64 KiB of text, a value under a key that names a secret, which
	// the verdicts of the redaction leave out (TestLargeRecordAllocations). Its line is short:
	// the value is written as "[redacted]", so the dispatcher allocates no buffer for it.
	secret := strings.Repeat("s", 1<<20)
	large := logged(func() {
		l.Log(TypeQuery, LevelInfo, "login failed", String("password", secret), String("user", "alice"))
	})
	query()
	empty()
	if n := testing.AllocsPerRun(1000, query); n != 1 {
		t.Errorf("a query record allocates %.1f times, want 1", n)
	}
	if n := testing.AllocsPerRun(1000, empty); n != 0 {
		t.Errorf("a record without texts allocates %.1f times, want 0", n)
	}
	if n := testing.AllocsPerRun(100, large); n != 1 {
		t.Errorf("a record of more than 64 KiB allocates %.1f times, want 1", n)
	}

	if s := l.Stats(); s.General.Dropped != 0 || s.Destinations[0].Dropped != 0 {
		t.Errorf("records dropped: %+v", s)
	}
}

// TestLargeRecordAllocations counts the allocations of Log alone, its dispatcher held, for
// records of more than 64 KiB of text cut by the redaction: with a key whose verdict is
// stored, as once the dispatcher has seen it, and with a key without a verdict stored,
// which Log then decides itself, allocating nothing. Each allocates as a query record does in
// the same queue: the block of its texts, and the event and the slice of fields that the
// held dispatcher never returns to the pool (TestLogAllocations counts a steady flow).
// Under the race detector, which adds allocations, the counts are only logged.
func TestLargeRecordAllocations(t *testing.T) {
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard, holdGeneral: make(chan struct{})})
	if err != nil {
		t.Fatal(err)
	}
	defer giveUp(t, l)
	fields := queryFields(0)
	query := testing.AllocsPerRun(100, func() { l.Log(TypeQuery, LevelInfo, "query", fields...) })
	secret := strings.Repeat("s", 1<<20)
	logLarge := func() {
		l.Log(TypeQuery, LevelInfo, "login failed", String("password", secret), String("user", "alice"))
	}
	unknown := testing.AllocsPerRun(100, logLarge)
	l.verdicts.store("password", true)
	l.verdicts.store("user", false)
	known := testing.AllocsPerRun(100, logLarge)
	t.Logf("allocations: query %.1f, large record without verdicts %.1f, with verdicts %.1f", query, unknown, known)
	if !raceEnabled && (query != 3 || unknown != query || known != query) {
		t.Errorf("allocations: query %.1f, want 3; large record without verdicts %.1f, with verdicts %.1f, want as the query",
			query, unknown, known)
	}
	if s := l.Stats(); s.General.Dropped != 0 {
		t.Errorf("records dropped: %+v", s.General)
	}
}
