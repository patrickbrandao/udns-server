package log

import (
	"flag"
	"io"
	"net/netip"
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

// TestPerformance records the cost per event and the allocations of queuing a record,
// and of encoding it. Without the race detector, queuing must not allocate.
func TestPerformance(t *testing.T) {
	if testing.Short() {
		t.Skip("benchmarks skipped in short mode")
	}
	if raceEnabled {
		// Under the race detector the costs are only logged: a fixed number of
		// iterations is enough, instead of a second of each benchmark followed by the
		// drain of the queues it filled.
		f := flag.Lookup("test.benchtime")
		old := f.Value.String()
		if err := f.Value.Set("2000x"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Value.Set(old) })
	}
	for name, bench := range map[string]func(*testing.B){
		"queue":          BenchmarkLog,
		"queue parallel": BenchmarkLogParallel,
		"disabled type":  BenchmarkLogDisabled,
		"encode":         BenchmarkEncode,
	} {
		res := testing.Benchmark(bench)
		t.Logf("%-14s %8d ns/event %6d allocs/event %6d B/event (race detector: %v)",
			name, res.NsPerOp(), res.AllocsPerOp(), res.AllocedBytesPerOp(), raceEnabled)
		if !raceEnabled && res.AllocsPerOp() != 0 {
			t.Errorf("%s: %d allocations per event, want 0", name, res.AllocsPerOp())
		}
	}
}
