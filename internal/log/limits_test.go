package log

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

// objectKeys returns the keys of a JSON object, in order, repeated ones included, and
// fails on invalid JSON.
func objectKeys(t *testing.T, line []byte) []string {
	t.Helper()
	if !json.Valid(line) || !utf8.Valid(line) {
		t.Fatalf("invalid JSON: %q", line)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		key, ok := tok.(string)
		if !ok {
			t.Fatalf("key %v in %s", tok, line)
		}
		keys = append(keys, key)
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

func checkUnique(t *testing.T, line []byte) {
	t.Helper()
	seen := map[string]bool{}
	for _, k := range objectKeys(t, line) {
		if seen[k] {
			t.Fatalf("repeated key %q in %s", k, line)
		}
		seen[k] = true
	}
}

func TestOverheadConstants(t *testing.T) {
	for name, c := range map[string]struct {
		typ   reflect.Type
		value uintptr
	}{
		"eventOverhead":  {reflect.TypeFor[event](), eventOverhead},
		"recordOverhead": {reflect.TypeFor[record](), recordOverhead},
		"fieldSize":      {reflect.TypeFor[Field](), fieldSize},
	} {
		if c.typ.Size() > c.value {
			t.Errorf("%s = %d, smaller than %s (%d bytes)", name, c.value, c.typ, c.typ.Size())
		}
	}
}

func TestUniqueKeys(t *testing.T) {
	r := newRecord(TypeService, LevelInfo, time.Unix(0, 0), "real",
		String("user", "alice"), String("user", "root"), String("user_2", "x"), String("user", "eve"),
		String("time", "t1"), String("_time", "t2"), String("truncated", "no"), String("msg", "fake"),
		String("msg", "fake 2"))
	checkUnique(t, r.buf)
	m := decode(t, string(r.buf))
	want := map[string]any{
		"msg": "real", "user": "alice", "user_2": "root", "user_2_2": "x", "user_3": "eve",
		"_time": "t1", "_time_2": "t2", "_truncated": "no", "_msg": "fake", "_msg_2": "fake 2",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %#v, want %#v in %s", k, m[k], v, r.buf)
		}
	}
	if _, ok := m["truncated"]; ok {
		t.Errorf("record marked as truncated: %s", r.buf)
	}
}

// TestRecordSizeLimit checks that a huge record is cut to MaxRecordSize, quickly, with
// the mark.
func TestRecordSizeLimit(t *testing.T) {
	huge := strings.Repeat("A", 64<<20)
	start := time.Now()
	for name, e := range map[string]*event{
		"message": newEvent(TypeService, LevelInfo, time.Unix(0, 0), huge, String("after", "x")),
		"field":   newEvent(TypeDebug, LevelDebug, time.Unix(0, 0), "m", String("before", "b"), String("data", huge), String("after", "x")),
		"key":     newEvent(TypeDebug, LevelDebug, time.Unix(0, 0), "m", String("before", "b"), Int(huge, 1)),
		"many fields": newEvent(TypeDebug, LevelDebug, time.Unix(0, 0), "m",
			func() []Field {
				f := make([]Field, 10000)
				for i := range f {
					f[i] = String(fmt.Sprintf("field_%d", i), strings.Repeat("v", 100))
				}
				return f
			}()...),
	} {
		buf := appendJSON(nil, e, "ns1")
		if len(buf) > MaxRecordSize || !bytes.HasSuffix(buf, []byte(truncatedMark)) {
			t.Errorf("%s: %d bytes, ends with %q", name, len(buf), buf[max(len(buf)-40, 0):])
		}
		checkUnique(t, buf)
		m := decode(t, string(buf))
		if m["truncated"] != true || m["level"] == nil || m["type"] == nil {
			t.Errorf("%s: %v", name, m["truncated"])
		}
	}
	// Encoding stops at the limit instead of encoding 64 MiB; the bound is far above the
	// time taken, a few milliseconds.
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("encoding took %v", d)
	}
}

// TestCutJSON cuts random records to random limits. The seed is logged, so that a
// failure can be repeated.
func TestCutJSON(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // test data, repeatable from the logged seed
	pieces := []string{"a", "é", "日本", "\U0001F600", "\"", "\\", "\n", "\x00", "\xff", " ", " ", "x,y", "}", `A`}
	text := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		return b.String()
	}
	var enc encoder
	for i := range 3000 {
		fields := make([]Field, rng.IntN(6))
		for j := range fields {
			switch rng.IntN(4) {
			case 0:
				fields[j] = Int(text(rng.IntN(4)+1), rng.IntN(1000)-500)
			case 1:
				fields[j] = Bool("flag", rng.IntN(2) == 0)
			default:
				fields[j] = String(text(rng.IntN(4)+1), text(rng.IntN(60)))
			}
		}
		typ := []Type{TypeService, TypeQuery, TypeDebug, TypeSecurity}[rng.IntN(4)]
		e := newEvent(typ, LevelInfo, time.Unix(int64(i), 0), text(rng.IntN(40)), fields...)
		full := enc.encode(nil, e, "ns1", 1<<20)
		limit := len(`{"truncated":true}`) + rng.IntN(len(full)+20)
		got := enc.encode([]byte("prefix"), e, "ns1", limit)
		if !bytes.HasPrefix(got, []byte("prefix")) {
			t.Fatalf("prefix lost: %q", got)
		}
		got = got[len("prefix"):]
		if len(got) > limit {
			t.Fatalf("limit %d: %d bytes: %s", limit, len(got), got)
		}
		checkUnique(t, got)
		if len(full) <= limit {
			if !bytes.Equal(got, full) {
				t.Fatalf("cut without need: %s, want %s", got, full)
			}
			continue
		}
		// Every member kept is a member of the full record, or a string value cut
		// short; the mark is the last member.
		keys := objectKeys(t, got)
		if keys[len(keys)-1] != "truncated" {
			t.Fatalf("no mark: %s", got)
		}
		var cut, whole map[string]any
		_ = json.Unmarshal(got, &cut)
		_ = json.Unmarshal(full, &whole)
		for _, k := range keys[:len(keys)-1] {
			if cut[k] == whole[k] {
				continue
			}
			c, ok1 := cut[k].(string)
			w, ok2 := whole[k].(string)
			if !ok1 || !ok2 || !strings.HasPrefix(w, c) || k != keys[len(keys)-2] {
				t.Fatalf("member %q = %#v, full record has %#v\ncut  %s\nfull %s", k, cut[k], whole[k], got, full)
			}
		}
	}
	// A limit too small for any member keeps only the mark.
	full := newRecord(TypeService, LevelInfo, time.Unix(0, 0), "m").buf
	if got := cutJSON(bytes.Clone(full), 0, len(`{"truncated":true}`)); string(got) != `{"truncated":true}` {
		t.Errorf("cut = %s", got)
	}
}

func TestAppendJSONStringMax(t *testing.T) {
	for _, s := range []string{strings.Repeat("é", 100), strings.Repeat("\x01", 50), strings.Repeat("日 \xff", 30)} {
		full := appendJSONString(nil, s)
		for limit := 2; limit <= len(full)+1; limit++ {
			got := appendJSONStringMax(nil, s, limit)
			var back, all string
			if len(got) > limit || json.Unmarshal(got, &back) != nil || json.Unmarshal(full, &all) != nil ||
				!strings.HasPrefix(all, back) || !utf8.Valid(got) {
				t.Fatalf("limit %d: %q", limit, got)
			}
			if limit >= len(full) && !bytes.Equal(got, full) {
				t.Fatalf("limit %d: %q, want %q", limit, got, full)
			}
		}
	}
}

// TestMemoryBoundedWithStuckDestination logs large records, each built on the spot as
// debug mode does, with a stuck destination, and checks the heap kept by the logger.
func TestMemoryBoundedWithStuckDestination(t *testing.T) {
	// The bound is the sum of the memory limits of the queues in use, plus room for
	// the test and the runtime.
	const limit = GeneralQueueMemory + SecurityQueueMemory + OutputQueueMemory + OutputSecurityMemory + 16<<20
	stuck := newBlockingWriter()
	hold := make(chan struct{})
	l, err := New(Options{Service: []Destination{DestStdout}, Debug: []Destination{DestStdout}, Stdout: stuck, holdGeneral: hold})
	if err != nil {
		t.Fatal(err)
	}
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	base := heap()
	// The general dispatcher is held: the entry queue keeps the records, with their
	// strings, up to its memory limit.
	for range 64 {
		l.Log(TypeDebug, LevelDebug, "api request", String("body", strings.Repeat("b", 1<<20)))
	}
	held := heap()
	if s := l.Stats(); s.General.Dropped == 0 || held > base+limit {
		t.Errorf("entry queue: heap grew %d MiB, dropped %d", (held-base)>>20, s.General.Dropped)
	}
	close(hold)
	for range 3000 {
		l.Log(TypeDebug, LevelDebug, "dns message", String("decoded", strings.Repeat("d", 64<<10)))
	}
	l.Info("huge", String("data", strings.Repeat("h", 64<<20)))
	waitFor(t, func() bool { return l.Stats().General.Len == 0 })
	grown := heap()
	s := l.Stats()
	t.Logf("heap grew %d MiB with the entry queue held, %d MiB with the output queue full; general dropped %d, destination %+v",
		(held-base)>>20, (grown-base)>>20, s.General.Dropped, s.Destinations[0])
	if grown > base+limit || s.Destinations[0].Dropped == 0 {
		t.Errorf("output queue: heap grew %d MiB, limit %d MiB", (grown-base)>>20, limit>>20)
	}
	close(stuck.release)
	shutdown(t, l, waitTimeout)
	s = l.Stats()
	checkBalance(t, s, 64+3000+1-s.General.Dropped)
	for _, line := range stuck.w.Lines() {
		if len(line) > MaxRecordSize {
			t.Fatalf("line of %d bytes", len(line))
		}
	}
}

// TestSecurityQueueMemory checks the memory limit of the security queue: a burst of
// security records too large for it is counted, never blocks, and the records that
// fit are written.
func TestSecurityQueueMemory(t *testing.T) {
	out := newCollector()
	l := mustNew(t, Options{Service: []Destination{DestStdout}, Stdout: out, securityMemory: 64 << 10, outputSecurityMemory: 64 << 10})
	for range 1000 {
		l.Security(LevelWarn, "login failed", String("user", strings.Repeat("u", 1000)))
	}
	shutdown(t, l, waitTimeout)
	s := l.Stats()
	if s.Security.Dropped == 0 || uint64(len(out.Lines())) != s.Destinations[0].Written {
		t.Errorf("stats %+v; %d lines", s, len(out.Lines()))
	}
	checkBalance(t, s, 1000-s.Security.Dropped)
}

// TestRemoteSyslogUDPLongRecord sends a record longer than a UDP syslog message: it is
// cut to fit, and the destination stays up for the next records.
func TestRemoteSyslogUDPLongRecord(t *testing.T) {
	pc, err := listenConfig.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	l := mustNew(t, Options{Service: []Destination{DestSyslogRemote}, Remote: RemoteOptions{Address: "udp://" + pc.LocalAddr().String()}})
	l.Info("long", String("data", strings.Repeat("A", 70000)))
	for i := range 20 {
		l.Security(LevelWarn, "login failed", Int("i", i))
	}
	_ = pc.SetReadDeadline(time.Now().Add(waitTimeout))
	buf := make([]byte, 1<<17)
	long := 0
	for range 21 {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n > syslogUDPMaxSize {
			t.Errorf("datagram of %d bytes", n)
		}
		m := parse5424(t, string(buf[:n]))
		if m.record["msg"] == "long" {
			long++
			if m.record["truncated"] != true {
				t.Errorf("long record not marked: %v", m.record)
			}
		}
	}
	shutdown(t, l, waitTimeout)
	if s := l.Stats().Destinations[0]; long != 1 || s.Written != 21 || s.Failed != 0 {
		t.Errorf("stats = %+v, long records %d", s, long)
	}
}

// TestLocalSyslogLongRecord sends a record of MaxRecordSize to the local datagram
// socket. Linux takes it whole; systems with a smaller limit (EMSGSIZE) get it cut.
func TestLocalSyslogLongRecord(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "log.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	l := mustNew(t, Options{Service: []Destination{DestSyslog}, Syslog: SyslogOptions{Path: path}})
	l.Info("long", String("data", strings.Repeat("A", 1<<20)))
	l.Security(LevelWarn, "after")
	_ = conn.SetReadDeadline(time.Now().Add(waitTimeout))
	buf := make([]byte, 1<<20)
	var got []string
	for range 2 {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, string(buf[:n]))
	}
	shutdown(t, l, waitTimeout)
	for _, msg := range got {
		m := rfc3164.FindStringSubmatch(msg)
		if m == nil {
			t.Fatalf("not a local syslog message: %.200q", msg)
		}
		rec := decode(t, m[3])
		if rec["msg"] == "long" && rec["truncated"] != true {
			t.Errorf("long record not marked")
		}
		t.Logf("message of %d bytes, msg %v", len(msg), rec["msg"])
	}
	if s := l.Stats().Destinations[0]; s.Written != 2 || s.Failed != 0 {
		t.Errorf("stats = %+v", s)
	}
}

// sizeConn is a datagram connection that refuses writes longer than limit with
// EMSGSIZE, and fails with err when set.
type sizeConn struct {
	net.Conn
	limit  int
	err    error
	writes [][]byte
	closed bool
}

func (c *sizeConn) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	if len(p) > c.limit {
		return 0, &net.OpError{Op: "write", Net: "unixgram", Err: os.NewSyscallError("write", syscall.EMSGSIZE)}
	}
	c.writes = append(c.writes, bytes.Clone(p))
	return len(p), nil
}

func (c *sizeConn) SetWriteDeadline(time.Time) error { return nil }
func (c *sizeConn) Close() error                     { c.closed = true; return nil }

// TestDatagramTooLong checks that EMSGSIZE shrinks the messages instead of taking the
// destination down.
func TestDatagramTooLong(t *testing.T) {
	clock := newFakeClock()
	conn := &sizeConn{limit: 1000}
	dials := 0
	s := newLocalSyslogSink(SyslogOptions{}, clock.Now)
	s.dial = func(context.Context) (net.Conn, string, error) { dials++; return conn, "unixgram", nil }
	c := &counter{}
	s.setCounter(c)
	long := newRecord(TypeService, LevelInfo, clock.Now(), "long", String("data", strings.Repeat("x", 5000)))
	short := newRecord(TypeSecurity, LevelWarn, clock.Now(), "short")
	for _, r := range []*record{long, short, long} {
		if err := s.write(r); err != nil {
			t.Fatal(err)
		}
	}
	if dials != 1 || conn.closed || c.written.Load() != 3 || s.maxDatagram > 1000 {
		t.Fatalf("dials %d, closed %v, written %d, limit %d", dials, conn.closed, c.written.Load(), s.maxDatagram)
	}
	for _, w := range conn.writes {
		m := rfc3164.FindStringSubmatch(string(w))
		if m == nil || len(w) > 1000 {
			t.Fatalf("message %q", w)
		}
		checkUnique(t, []byte(m[3]))
	}
	// Not even the smallest message fits: the record fails, the connection stays.
	conn.limit = 10
	if err := s.write(short); !errors.Is(err, syscall.EMSGSIZE) || conn.closed {
		t.Errorf("write = %v, closed %v", err, conn.closed)
	}
	conn.limit = syslogMinDatagram - 1
	if err := s.write(long); !errors.Is(err, syscall.EMSGSIZE) || conn.closed || s.maxDatagram != syslogMinDatagram {
		t.Errorf("write = %v, closed %v, limit %d", err, conn.closed, s.maxDatagram)
	}
	// A busy receiver loses the record, without a pause.
	conn.err = &net.OpError{Op: "write", Net: "unixgram", Err: os.NewSyscallError("write", syscall.ENOBUFS)}
	if err := s.write(short); err == nil || conn.closed || !s.retryAt.IsZero() {
		t.Errorf("write = %v, closed %v, retry at %v", err, conn.closed, s.retryAt)
	}
	// Any other error is a connection failure.
	conn.err = errors.New("reset")
	if err := s.write(short); err == nil || !conn.closed || s.retryAt.IsZero() {
		t.Errorf("write = %v, closed %v", err, conn.closed)
	}
	if c.failed.Load() != 4 || c.written.Load() != 3 {
		t.Errorf("written %d, failed %d", c.written.Load(), c.failed.Load())
	}
}

// TestFileLimitsWhenRotationFails makes every rotation and deletion fail: the files
// stop growing at MaxSize and MaxAge, the records count as failed, and writing resumes
// once rotation works again.
func TestFileLimitsWhenRotationFails(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	const maxSize = 20000
	s, errs := newTestFileSink(t, dir, maxSize, 7*time.Hour, clock)
	broken := errors.New("read-only file system")
	s.rename = func(string, string) error { return broken }
	s.remove = func(string) error { return broken }
	c := &counter{onError: func(err error) { *errs = append(*errs, err) }}
	s.setCounter(c)
	pad := strings.Repeat("p", 200)
	for range 2000 {
		_ = s.write(newRecord(TypeService, LevelInfo, clock.Now(), "rec", String("pad", pad)))
		_ = s.flush()
		if _, total := dirFiles(t, dir); total > maxSize {
			t.Fatalf("total %d passes %d", total, maxSize)
		}
		clock.Advance(time.Millisecond)
	}
	if c.failed.Load() == 0 || c.written.Load() == 0 || !errors.Is((*errs)[0], broken) {
		t.Fatalf("written %d, failed %d, errors %v", c.written.Load(), c.failed.Load(), len(*errs))
	}
	if err := s.write(newRecord(TypeService, LevelInfo, clock.Now(), "rec")); !errors.Is(err, errFilesFull) || !errors.Is(err, broken) {
		t.Errorf("write = %v", err)
	}

	// Rotation works again: after the retry pause, the files rotate and writing goes on.
	s.rename = os.Rename
	s.remove = os.Remove
	clock.Advance(rotateRetry)
	failed := c.failed.Load()
	for range 200 {
		writeAt(t, s, clock, TypeService, "back")
	}
	if c.failed.Load() != failed || s.files[0].rotateErr != nil {
		t.Errorf("failed %d after recovery, rotation error %v", c.failed.Load()-failed, s.files[0].rotateErr)
	}
	if _, total := dirFiles(t, dir); total > maxSize || total != s.total {
		t.Errorf("on disk %d, tracked %d", total, s.total)
	}
}

// TestFileAgeLimitWhenRotationFails checks that a file whose rotation fails stops
// taking records when its oldest record reaches MaxAge.
func TestFileAgeLimitWhenRotationFails(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	s, errs := newTestFileSink(t, dir, 0, 7*time.Hour, clock)
	broken := errors.New("read-only file system")
	s.rename = func(string, string) error { return broken }
	writeAt(t, s, clock, TypeQuery, "q")
	clock.Advance(2 * time.Hour)
	// Past its segment but within MaxAge: the file still takes records.
	writeAt(t, s, clock, TypeQuery, "rotation failed, still young")
	q := &s.files[fileSlot(TypeQuery)]
	if q.rotateErr == nil || len(*errs) != 1 {
		t.Fatalf("rotation error %v, errors %v", q.rotateErr, *errs)
	}
	s.maintain() // within the retry pause: no new attempt
	if len(*errs) != 1 {
		t.Errorf("errors = %v", *errs)
	}
	clock.Advance(5 * time.Hour)
	err := s.write(newRecord(TypeQuery, LevelInfo, clock.Now(), "too old"))
	if err == nil || !strings.Contains(err.Error(), "max_age") || !errors.Is(err, broken) {
		t.Errorf("write = %v", err)
	}
}

// TestFileReadOnlyFolder makes the log folder read-only while the logger runs.
func TestFileReadOnlyFolder(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores folder permissions")
	}
	dir := t.TempDir()
	const maxSize = 20000
	l, err := New(Options{Service: []Destination{DestFile}, File: FileOptions{Dir: dir, MaxSize: maxSize}})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("first")
	waitFor(t, func() bool { return l.Stats().Destinations[0].Written == 1 })
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	const n = 2000
	for i := range n {
		l.Info("rec", Int("i", i), String("pad", strings.Repeat("p", 200)))
	}
	shutdown(t, l, waitTimeout)
	s := l.Stats()
	if _, total := dirFiles(t, dir); total > maxSize || s.Destinations[0].Failed == 0 {
		t.Errorf("total %d, stats %+v", total, s.Destinations[0])
	}
	checkBalance(t, s, n+1-s.General.Dropped)
}

// TestFileSizeLimitDeletesQueriesFirst floods the query log: the rotated query and
// debug files are deleted before the service file, which holds the security records.
func TestFileSizeLimitDeletesQueriesFirst(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	const maxSize = 20000
	s, errs := newTestFileSink(t, dir, maxSize, 0, clock)
	writeAt(t, s, clock, TypeSecurity, "login failed")
	clock.Advance(time.Second)
	for range 40 {
		writeAt(t, s, clock, TypeService, strings.Repeat("s", 200))
	}
	if err := s.rotate(&s.files[0]); err != nil {
		t.Fatal(err)
	}
	oldest := s.rotated[0].name
	for i := range 2000 {
		typ := TypeQuery
		if i%10 == 0 {
			typ = TypeDebug
		}
		clock.Advance(time.Second)
		writeAt(t, s, clock, typ, strings.Repeat("q", 100))
		if _, total := dirFiles(t, dir); total > maxSize {
			t.Fatalf("total %d", total)
		}
	}
	names, _ := dirFiles(t, dir)
	if !strings.Contains(strings.Join(names, ","), oldest) {
		t.Errorf("service file %s deleted before the query files: %v", oldest, names)
	}
	data, err := os.ReadFile(filepath.Join(dir, oldest))
	if err != nil || !strings.Contains(string(data), "login failed") {
		t.Errorf("security record lost: %v", err)
	}
	if len(*errs) != 0 {
		t.Errorf("errors: %v", *errs)
	}
	// Only service files left: they go too, oldest first.
	for range 200 {
		clock.Advance(time.Second)
		writeAt(t, s, clock, TypeService, strings.Repeat("s", 200))
	}
	if names, _ := dirFiles(t, dir); strings.Contains(strings.Join(names, ","), oldest) {
		t.Errorf("oldest service file kept: %v", names)
	}
}
