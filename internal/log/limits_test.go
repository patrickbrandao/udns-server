package log

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

// TestStructureMemory checks the memory charged for the structures: the block the
// allocator hands out for each.
func TestStructureMemory(t *testing.T) {
	for name, c := range map[string]struct {
		typ   reflect.Type
		value int64
	}{
		"eventMemory":  {reflect.TypeFor[event](), eventMemory},
		"recordMemory": {reflect.TypeFor[record](), recordMemory},
	} {
		if got := allocSize(int(c.typ.Size()), true); got != c.value {
			t.Errorf("%s = %d, but the allocator hands out %d bytes for %s (%d bytes)", name, c.value, got, c.typ, c.typ.Size())
		}
	}
	if size := reflect.TypeFor[Field]().Size(); size != fieldSize {
		t.Errorf("fieldSize = %d, but a Field takes %d bytes", fieldSize, size)
	}
}

// TestFreshSlicesFit checks that a slice allocated for a record is reused by the next
// record of the same size, so that records of a steady size do not allocate, and that
// the memory charged stays close to the size of the record.
func TestFreshSlicesFit(t *testing.T) {
	for n := 0; n <= MaxFields; n++ {
		f := fitFields(nil, make([]Field, n))
		if !fitsCap(cap(f), n, 1) {
			t.Errorf("%d fields: capacity %d does not fit", n, cap(f))
		}
	}
	for n := 1; n <= 2*MaxRecordSize; n += 1 + n/64 {
		var r record
		r.setLine(make([]byte, n))
		if !fitsCap(cap(r.buf), n, 64) || recordSize(&r) > int64(recordMemory+n+n/4+64) {
			t.Errorf("line of %d bytes: capacity %d does not fit", n, cap(r.buf))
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

// encodeAllocated returns the record of e and the bytes allocated to encode it: the
// least of three runs, so that allocations by other goroutines, such as those of an
// earlier test still finishing, do not count.
func encodeAllocated(e *event) ([]byte, uint64) {
	var buf []byte
	least := uint64(math.MaxUint64)
	for range 3 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		buf = appendJSON(nil, e, "ns1")
		runtime.ReadMemStats(&after)
		least = min(least, after.TotalAlloc-before.TotalAlloc)
	}
	return buf, least
}

// TestRecordSizeLimit checks that a huge record is cut to MaxRecordSize, with the mark,
// and that encoding stops at the limit: it allocates about the record, not the 64 MiB
// of the input. The measure is in bytes, not time, so that a loaded machine does not
// change the result; the time is only logged.
func TestRecordSizeLimit(t *testing.T) {
	huge := strings.Repeat("A", 64<<20)
	// The record, grown by append, plus the scratch of the encoder: far below the input
	// (64 MiB, or 1.1 MB for the many fields).
	const maxAllocated = 1 << 20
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
		buf, allocated := encodeAllocated(e)
		t.Logf("%s: %d bytes allocated", name, allocated)
		if allocated > maxAllocated {
			t.Errorf("%s: encoding allocated %d bytes, more than %d", name, allocated, maxAllocated)
		}
		if len(buf) > MaxRecordSize || !bytes.HasSuffix(buf, []byte(truncatedMark)) {
			t.Errorf("%s: %d bytes, ends with %q", name, len(buf), buf[max(len(buf)-40, 0):])
		}
		checkUnique(t, buf)
		m := decode(t, string(buf))
		if m["truncated"] != true || m["level"] == nil || m["type"] == nil {
			t.Errorf("%s: %v", name, m["truncated"])
		}
	}
	t.Logf("encoding took %v", time.Since(start))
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

// TestMemoryBoundedWithStuckDestination logs large records with a stuck destination, and
// checks the heap kept by the logger. The records share their large texts, as a caller
// that logs parts of one buffer would: the logger copies what it keeps of them, at most
// textBudget bytes of text per record. The records are enough for their copies to take
// about twice the bound: without the memory limits, the heap passes it.
//
// The memory limit of the general entry queue is 16 MiB, a quarter of production, and
// 4 MiB under the race detector, which makes each copy slower; the limit of the general
// part of the output queue is 2 MiB. The bound is the sum of the limits in use, whatever
// they are. In production, with one destination, that sum is 64 + 4 + 8 + 4 = 80 MiB; the
// capacity tests check that each limit takes its queue.
func TestMemoryBoundedWithStuckDestination(t *testing.T) {
	// The bound is what the logger may hold with its one destination stuck: the memory
	// limits of the queues in use (16 or 4, + 4 + 2 + 4 MiB), the channel arrays (one
	// pointer per slot), the buffer of the standard output and the scratch of the two
	// encoders, plus a margin for the heap that the test and the runtime use meanwhile
	// (measured under 1 MiB; see the test log).
	const (
		generalMemory = stuckGeneralMemory
		outputMemory  = 2 << 20
		// The channel arrays, the buffer of the standard output, the line and key scratch
		// of the two encoders, and the verdicts of the redaction.
		fixed = 8*(DefaultGeneralCapacity+DefaultSecurityCapacity+DefaultOutputCapacity+DefaultSecurityCapacity) +
			writeBufferSize + MaxRecordSize + 2*(2*MaxRecordSize+MaxRecordSize) + 8*verdictSlots
		margin = 4 << 20
		limit  = generalMemory + SecurityQueueMemory + outputMemory + OutputSecurityMemory + fixed + margin
		// More records than the entry queue takes: without its limit, their copies would
		// take twice the bound.
		large = 2*limit/textBudget + 16
	)
	stuck := newBlockingWriter()
	hold := make(chan struct{})
	l, err := New(Options{
		Service: []Destination{DestStdout}, Debug: []Destination{DestStdout}, Stdout: stuck, holdGeneral: hold,
		generalMemory: generalMemory, outputMemory: outputMemory,
	})
	if err != nil {
		t.Fatal(err)
	}
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	body := strings.Repeat("b", 1<<20)
	decoded := strings.Repeat("d", 64<<10)
	huge := strings.Repeat("h", 64<<20)
	base := heap()
	// The general dispatcher is held: the entry queue keeps the records, with the copies of
	// their texts, up to its memory limit. A record keeps textBudget bytes of its body of
	// 1 MiB.
	for range large {
		l.Log(TypeDebug, LevelDebug, "api request", String("body", body))
	}
	held := heap()
	chargedHeld := l.general.bytes.Load()
	if s := l.Stats(); s.General.Dropped == 0 || held > base+limit {
		t.Errorf("entry queue: heap grew %d MiB, dropped %d", (held-base)>>20, s.General.Dropped)
	}
	// The records held take the memory they are charged, within the limit of the queue, plus
	// the margin of the heap that the test and the runtime use meanwhile: a record charged
	// less than it holds would let the queue hold more than its limit.
	if grown := float64(held) - float64(base); grown > float64(chargedHeld)+1<<20 || chargedHeld > generalMemory {
		t.Errorf("entry queue: heap grew %.0f bytes for %d bytes charged, limit %d", grown, chargedHeld, generalMemory)
	}
	close(hold)
	// The dispatcher is done with a batch when every record was dropped by the entry
	// queue or handed to the output: a state, not a time, so that a loaded machine only
	// makes the wait longer.
	o := l.outputs[0]
	handled := func(n uint64) {
		t.Helper()
		waitState(t, func() bool { return o.received.Load()+l.general.dropped.Load() == n })
	}
	handled(large)
	// More records of 64 KiB than the general part of the output queue takes; they fit
	// in the entry queue, now empty.
	const medium = outputMemory/(64<<10) + 16
	for range medium {
		l.Log(TypeDebug, LevelDebug, "dns message", String("decoded", decoded))
	}
	handled(large + medium)
	l.Info("huge", String("data", huge))
	handled(large + medium + 1)
	grown := heap()
	// The shared texts were in the heap at base, and stay in it until here.
	runtime.KeepAlive(body)
	runtime.KeepAlive(decoded)
	runtime.KeepAlive(huge)
	s := l.Stats()
	t.Logf("bound %d bytes; heap grew %d bytes with the entry queue held (%d charged), %d bytes with the output queue full; general dropped %d, destination %+v",
		limit, int64(held)-int64(base), chargedHeld, int64(grown)-int64(base), s.General.Dropped, s.Destinations[0]) //nolint:gosec // heap sizes fit in int64
	if grown > base+limit || s.Destinations[0].Dropped == 0 {
		t.Errorf("output queue: heap grew %d MiB, limit %d MiB", (grown-base)>>20, limit>>20)
	}
	close(stuck.release)
	shutdown(t, l, stateTimeout)
	s = l.Stats()
	checkBalance(t, s, large+medium+1-s.General.Dropped)
	for _, line := range stuck.w.Lines() {
		if len(line) > MaxRecordSize {
			t.Fatalf("line of %d bytes", len(line))
		}
	}
}

// The typical record (D-0053, "Registro típico"): a query or a login with the fields of
// specs/014, the client address in full IPv6, a zone of 30 characters and a queried name of
// up to typicalName characters. The client is a text, not an IP field, so that the record
// also counts the address among its texts, as a caller that logs it as text would.
const (
	typicalClient = "2001:0db8:85a3:1234:5678:8a2e:0370:7334"
	typicalZone   = "zone-of-thirty-characters.com."
	typicalName   = 100
)

// queryName returns a queried name of n characters, at least len(typicalZone)+2, that ends
// in typicalZone.
func queryName(n int) string {
	return strings.Repeat("w", n-len(typicalZone)-1) + "." + typicalZone
}

// queryRecord returns the fields of a query record (specs/014): origin, port, transport,
// zone, name, type, response code, size, duration and view, with a name of name
// characters.
func queryRecord(name, i int) []Field {
	return []Field{
		String("client", typicalClient), Int("port", 40000+i%20000), String("transport", "udp"),
		String("zone", typicalZone), String("name", queryName(name)), String("qtype", "AAAA"),
		String("rcode", "NOERROR"), Int("size", 1232), Duration("duration_ms", 150*time.Microsecond),
		String("view", "default"),
	}
}

// queryFields are the fields of the typical query record.
func queryFields(i int) []Field { return queryRecord(typicalName, i) }

// loginFields are the fields of the typical security record, a failed login: the account,
// the client address and port, the method, the reason and the path.
func loginFields(i int) []Field {
	return []Field{
		String("user", "alice@example.net"), String("client", typicalClient), Int("port", 50000+i%10000),
		String("method", "password"), String("reason", "wrong password"), String("path", "/api/v1/login"),
	}
}

// padTo returns fields whose record counts at most size bytes in an entry queue, as
// close to it as the size classes of the allocator allow, by padding the last string
// field.
func padTo(t *testing.T, msg string, fields []Field, size int) []Field {
	t.Helper()
	charged := int(eventSize(msg, fitFields(nil, fields)))
	if charged > size {
		t.Fatalf("record counts %d bytes, more than %d", charged, size)
	}
	f := append([]Field(nil), fields...)
	last := len(f) - 1
	value := f[last].str
	for pad := size - charged; pad >= 0; pad-- {
		f[last] = String(f[last].Key, value+strings.Repeat("p", pad))
		if eventSize(msg, fitFields(nil, f)) <= int64(size) {
			return f
		}
	}
	t.Fatalf("no padding fits in %d bytes", size)
	return nil
}

// padLine returns fields whose record has a line of exactly size bytes, with server
// "ns1", by padding the last field, a string.
func padLine(t *testing.T, typ Type, msg string, fields []Field, size int) []Field {
	t.Helper()
	f := append([]Field(nil), fields...)
	last := len(f) - 1
	if f[last].kind != kindString {
		t.Fatalf("the last field, %s, is not a string", f[last].Key)
	}
	pad := size - encodedSize(typ, msg, f)
	if pad < 0 {
		t.Fatalf("the line has %d bytes, more than %d", encodedSize(typ, msg, f), size)
	}
	f[last] = String(f[last].Key, f[last].str+strings.Repeat("p", pad))
	if n := encodedSize(typ, msg, f); n != size {
		t.Fatalf("padded line of %d bytes, want %d", n, size)
	}
	return f
}

// encodedSize is the length of the JSON line of a record, with server "ns1".
func encodedSize(typ Type, msg string, fields []Field) int {
	return len(newRecord(typ, LevelInfo, time.Unix(0, 0), msg, fields...).buf)
}

// outputFields returns the fields of the largest record padded from typical, by its
// last field, that counts at most 1 KiB in an output queue: the structure and the size
// class of the line.
func outputFields(t *testing.T, typ Type, msg string, typical []Field) []Field {
	t.Helper()
	for line := 1024 - recordMemory; line > encodedSize(typ, msg, typical); line-- {
		f := padLine(t, typ, msg, typical, line)
		if recordSize(newRecord(typ, LevelInfo, time.Unix(0, 0), msg, f...)) <= 1024 {
			return f
		}
	}
	t.Fatal("no padded record fits in 1 KiB")
	return nil
}

// giveUp shuts l down with a context that has already ended: the records left in the
// queues are counted as dropped instead of written. Tests that fill a queue only to look
// at it use it, since writing every record proves nothing more there and takes long
// under the race detector. Shutdown may also find everything written.
func giveUp(t *testing.T, l *Logger) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Shutdown(ctx); err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("Shutdown = %v", err)
	}
}

// capacityQueue is a queue checked by the capacity tests, with the typical record of the
// rule (D-0053) and the record that counts 1 KiB.
type capacityQueue struct {
	name     string
	typ      Type
	msg      string
	fields   func(i int) []Field // the typical record; padded to 1 KiB as counted
	capacity int
}

// TestEntryQueuesHoldTheirCapacity fills each entry queue, with its dispatcher held,
// with as many records as its capacity, at the capacities and memory limits of
// production: with the typical record of the rule, a query with a name of typicalName
// characters or a login, and with records that count as close to 1 KiB as the size
// classes allow. None is dropped for memory; only the record past the capacity is
// (D-0053).
func TestEntryQueuesHoldTheirCapacity(t *testing.T) {
	for _, q := range []capacityQueue{
		{"general", TypeQuery, "query", queryFields, DefaultGeneralCapacity},
		{"security", TypeSecurity, "login failed", loginFields, DefaultSecurityCapacity},
	} {
		for _, rec := range []struct {
			name   string
			fields []Field
		}{
			{"typical record", q.fields(0)},
			{"1 KiB as counted", padTo(t, q.msg, q.fields(0), 1024)},
		} {
			t.Run(q.name+"/"+rec.name, func(t *testing.T) {
				charged := eventSize(q.msg, fitFields(nil, rec.fields))
				t.Logf("%d fields, a line of %d bytes, %d bytes counted", len(rec.fields), encodedSize(q.typ, q.msg, rec.fields), charged)
				if charged > 1024 {
					t.Fatalf("the record counts %d bytes, more than 1 KiB", charged)
				}
				hold := make(chan struct{})
				opts := Options{Service: []Destination{DestStdout}, Query: []Destination{DestStdout}, Stdout: io.Discard}
				if q.typ == TypeSecurity {
					opts.holdSecurity = hold
				} else {
					opts.holdGeneral = hold
				}
				l, err := New(opts)
				if err != nil {
					t.Fatal(err)
				}
				defer giveUp(t, l)
				entry := func(s Stats) QueueStats {
					if q.typ == TypeSecurity {
						return s.Security
					}
					return s.General
				}
				for range q.capacity {
					l.Log(q.typ, LevelInfo, q.msg, rec.fields...)
				}
				if s := entry(l.Stats()); s.Dropped != 0 || s.Len != q.capacity || s.Cap != q.capacity {
					t.Fatalf("%+v, want %d records and none dropped", s, q.capacity)
				}
				l.Log(q.typ, LevelInfo, q.msg, rec.fields...)
				if s := entry(l.Stats()); s.Dropped != 1 {
					t.Errorf("record past the capacity: %+v", s)
				}
			})
		}
	}
}

// TestOutputQueuesHoldTheirCapacity fills each part of the output queue of a stuck
// destination with as many records as its capacity, at the capacities and memory limits
// of production: with the typical record of the rule and with records that count at most
// 1 KiB. None is dropped for memory; only the record past the capacity is (D-0053).
func TestOutputQueuesHoldTheirCapacity(t *testing.T) {
	for _, q := range []capacityQueue{
		{"general", TypeQuery, "query", queryFields, DefaultOutputCapacity},
		{"security", TypeSecurity, "login failed", loginFields, DefaultSecurityCapacity},
	} {
		for _, rec := range []struct {
			name   string
			fields []Field
		}{
			{"typical record", q.fields(0)},
			{"1 KiB as counted", outputFields(t, q.typ, q.msg, q.fields(0))},
		} {
			t.Run(q.name+"/"+rec.name, func(t *testing.T) {
				charged := recordSize(newRecord(q.typ, LevelInfo, time.Unix(0, 0), q.msg, rec.fields...))
				t.Logf("a line of %d bytes, %d bytes counted", encodedSize(q.typ, q.msg, rec.fields), charged)
				if charged > 1024 {
					t.Fatalf("the record counts %d bytes, more than 1 KiB", charged)
				}
				fillOutputQueue(t, q, rec.fields)
			})
		}
	}
}

// fillOutputQueue fills the part of q in the output queue of a stuck destination with
// records of fields, and checks that it takes its capacity and drops only the record past
// it.
func fillOutputQueue(t *testing.T, q capacityQueue, fields []Field) {
	t.Helper()
	stuck := newBlockingWriter()
	l, err := New(Options{Server: "ns1", Service: []Destination{DestStdout}, Query: []Destination{DestStdout}, Stdout: stuck})
	if err != nil {
		t.Fatal(err)
	}
	o := l.outputs[0]
	p := &o.gen
	if q.typ == TypeSecurity {
		p = &o.sec
	}
	var sent uint64
	log := func() {
		l.Log(q.typ, LevelInfo, q.msg, fields...)
		sent++
	}
	entryDropped := func() uint64 {
		if q.typ == TypeSecurity {
			return l.security.dropped.Load()
		}
		return l.general.dropped.Load()
	}
	// The dispatcher is done when every record was handed to the output or dropped by
	// the entry queue, which the batches below keep from happening.
	dispatched := func() {
		t.Helper()
		waitState(t, func() bool { return o.received.Load()+entryDropped() == sent })
		if n := entryDropped(); n != 0 {
			t.Fatalf("entry queue dropped %d records", n)
		}
	}
	// The first record blocks the destination in its write; the next ones wait in the
	// output queue. They are sent in batches that the entry queue takes whole, however
	// slow the dispatcher is.
	log()
	<-stuck.entered
	for i := range q.capacity {
		log()
		if i%1024 == 1023 {
			dispatched()
		}
	}
	dispatched()
	per := p.bytes.Load() / int64(len(p.ch))
	t.Logf("%d records of %d bytes, %d bytes each in the output queue", len(p.ch), encodedSize(q.typ, q.msg, fields), per)
	if per > 1024 {
		t.Errorf("records count %d bytes, more than 1 KiB", per)
	}
	if d := l.Stats().Destinations[0]; d.Dropped != 0 || d.Len != q.capacity {
		t.Errorf("%+v, want %d records and none dropped", d, q.capacity)
	}
	log()
	dispatched()
	if d := l.Stats().Destinations[0]; d.Dropped != 1 || d.Cap != DefaultOutputCapacity+DefaultSecurityCapacity {
		t.Errorf("record past the capacity: %+v", d)
	}
	giveUp(t, l)
	close(stuck.release)
	checkBalance(t, l.Stats(), sent)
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
	l := mustNew(t, Options{Service: []Destination{DestSyslogRemote}, Remote: RemoteOptions{Address: "udp://" + pc.LocalAddr().String()}, syslogTimeout: waitTimeout})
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
	l := mustNew(t, Options{Service: []Destination{DestSyslog}, Syslog: SyslogOptions{Path: path}, syslogTimeout: waitTimeout})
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

// TestFileAgeLimitWhenRotationFails checks that the retention holds when a file cannot
// be rotated: once its oldest record reaches MaxAge, the active file is truncated, on
// the next record or by the periodic maintenance, and keeps taking records (D-0053).
func TestFileAgeLimitWhenRotationFails(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	s, errs := newTestFileSink(t, dir, 0, 7*time.Hour, clock)
	broken := errors.New("read-only file system")
	s.rename = func(string, string) error { return broken }
	path := filepath.Join(dir, "query.log")
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	writeAt(t, s, clock, TypeQuery, "oldest")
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
	// The oldest record reaches MaxAge: the next record finds the file truncated.
	clock.Advance(5 * time.Hour)
	if err := s.write(newRecord(TypeQuery, LevelInfo, clock.Now(), "after max_age")); err != nil {
		t.Fatalf("write = %v", err)
	}
	if err := s.flush(); err != nil {
		t.Fatal(err)
	}
	if got := read(); strings.Contains(got, "oldest") || strings.Contains(got, "still young") || !strings.Contains(got, "after max_age") {
		t.Errorf("query.log = %q", got)
	}
	if _, total := dirFiles(t, dir); total != s.total || q.start != clock.Now() {
		t.Errorf("on disk %d, tracked %d, start %v", total, s.total, q.start)
	}
	// Without new records, the maintenance truncates it too.
	clock.Advance(7 * time.Hour)
	s.maintain()
	if got := read(); got != "" || s.total != 0 {
		t.Errorf("query.log = %q, tracked %d", got, s.total)
	}
	if c := s.c; c.failed.Load() != 0 {
		t.Errorf("%d records failed", c.failed.Load())
	}
	// When the file cannot be truncated either, it takes no record.
	writeAt(t, s, clock, TypeQuery, "kept")
	clock.Advance(7 * time.Hour)
	s.truncate = func(string, int64) error { return broken }
	s.files[fileSlot(TypeQuery)].retryAt = time.Time{}
	err := s.write(newRecord(TypeQuery, LevelInfo, clock.Now(), "too old"))
	if err == nil || !strings.Contains(err.Error(), "max_age") || !errors.Is(err, broken) {
		t.Errorf("write = %v", err)
	}
}

// TestQueryFloodKeepsServiceFiles fills the log files with service records, then floods
// them with query and debug records: no service file is deleted for them, and the
// records that do not fit count as failed (D-0053).
func TestQueryFloodKeepsServiceFiles(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	const maxSize = 20000
	s, _ := newTestFileSink(t, dir, maxSize, 0, clock)
	writeAt(t, s, clock, TypeSecurity, "login failed")
	for s.total < maxSize-1000 {
		clock.Advance(time.Second)
		writeAt(t, s, clock, TypeService, strings.Repeat("s", 200))
	}
	service, _ := dirFiles(t, dir)
	for i := range 2000 {
		typ := TypeQuery
		if i%10 == 0 {
			typ = TypeDebug
		}
		clock.Advance(time.Second)
		_ = s.write(newRecord(typ, LevelInfo, clock.Now(), strings.Repeat("q", 100)))
		_ = s.flush()
		if _, total := dirFiles(t, dir); total > maxSize {
			t.Fatalf("total %d", total)
		}
	}
	names, _ := dirFiles(t, dir)
	all := "," + strings.Join(names, ",") + ","
	for _, name := range service {
		if !strings.Contains(all, ","+name+",") {
			t.Errorf("service file %s deleted by query records: %v", name, names)
		}
	}
	if s.c.failed.Load() == 0 || s.c.written.Load() == 0 {
		t.Errorf("written %d, failed %d", s.c.written.Load(), s.c.failed.Load())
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

// gateWriter discards what it writes. While its gate is shut, every write waits for
// the gate to open; it stands for a destination that gets stuck and comes back.
type gateWriter struct {
	mu      sync.Mutex
	gate    chan struct{}
	waiting atomic.Int32
}

func newGateWriter() *gateWriter { return &gateWriter{gate: make(chan struct{})} }

func (w *gateWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	g := w.gate
	w.mu.Unlock()
	w.waiting.Add(1)
	<-g
	w.waiting.Add(-1)
	return len(p), nil
}

func (w *gateWriter) open() {
	w.mu.Lock()
	close(w.gate)
	w.mu.Unlock()
}

func (w *gateWriter) shut() {
	w.mu.Lock()
	w.gate = make(chan struct{})
	w.mu.Unlock()
}

// heapInUse returns the live heap, after two collections, so that the pools of the
// logger, which keep their objects for one collection, are empty.
func heapInUse() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// TestOutputQueueChargeAfterBurst fills each part of the output queue of a stuck
// destination with typical records just after a burst of large records, whose buffers
// went back to the pool. The typical records count about their size, so the part takes
// its whole capacity and drops none (specs/014: a flood of queries loses no security
// record); and the memory the logger holds is at most what the queue counts, so the
// memory limit still bounds it. The general part has half its memory limit of
// production, still more than the typical records count, so that the burst that fills
// it takes less time under the race detector.
func TestOutputQueueChargeAfterBurst(t *testing.T) {
	const outputMemory = OutputQueueMemory / 2
	for _, q := range []struct {
		name     string
		typ      Type
		msg      string
		fields   func(i int) []Field
		capacity int
	}{
		{"general", TypeQuery, "query", queryFields, DefaultOutputCapacity},
		{"security", TypeSecurity, "login failed", loginFields, DefaultSecurityCapacity},
	} {
		t.Run(q.name, func(t *testing.T) {
			w := newGateWriter()
			l, err := New(Options{
				Server: "ns1", Service: []Destination{DestStdout}, Query: []Destination{DestStdout},
				Debug: []Destination{DestStdout}, Stdout: w, outputMemory: outputMemory,
			})
			if err != nil {
				t.Fatal(err)
			}
			o := l.outputs[0]
			p := &o.gen
			if q.typ == TypeSecurity {
				p = &o.sec
			}
			base := heapInUse()
			dispatched := func(n uint64) {
				t.Helper()
				waitState(t, func() bool {
					return o.received.Load()+l.general.dropped.Load()+l.security.dropped.Load() == n
				})
			}
			// A burst of large records, held by the stuck destination, then written:
			// their buffers, of 8 KiB, go back to the pool.
			const burst = outputMemory/(8<<10) + 64
			large := strings.Repeat("d", 7<<10)
			sent := uint64(0)
			for range burst {
				l.Log(TypeDebug, LevelDebug, "dns message", String("decoded", large))
				sent++
			}
			dispatched(sent)
			waitState(t, func() bool { return w.waiting.Load() == 1 })
			w.open()
			waitState(t, func() bool {
				d := l.Stats().Destinations[0]
				return d.Written+d.Dropped+d.Failed == o.received.Load() && d.Len == 0
			})
			w.shut()
			// The destination gets stuck again on the first record; the next ones wait in
			// the queue, sent in batches that the entry queue takes whole.
			l.Log(q.typ, LevelInfo, q.msg, q.fields(0)...)
			sent++
			waitState(t, func() bool { return w.waiting.Load() == 1 })
			before := l.Stats().Destinations[0].Dropped
			for i := range q.capacity {
				l.Log(q.typ, LevelInfo, q.msg, q.fields(i)...)
				sent++
				if i%1024 == 1023 {
					dispatched(sent)
				}
			}
			dispatched(sent)
			d := l.Stats().Destinations[0]
			if d.Dropped != before || len(p.ch) != q.capacity {
				t.Errorf("%d records queued, %d dropped, want %d and none", len(p.ch), d.Dropped-before, q.capacity)
			}
			held := heapInUse()
			charged := p.bytes.Load()
			grown := int64(held) - int64(base) //nolint:gosec // heap sizes fit in int64
			t.Logf("%d records queued, %d bytes each counted; heap grew %d bytes, %d counted",
				len(p.ch), charged/int64(max(len(p.ch), 1)), grown, charged)
			// The margin covers the buffer of the standard output, the scratch of the
			// encoders and what the runtime and the test allocate meanwhile.
			const margin = 1 << 20
			if grown > charged+margin {
				t.Errorf("the queue holds %d bytes but counts %d", grown, charged)
			}
			giveUp(t, l)
			w.open()
			checkBalance(t, l.Stats(), sent-l.Stats().General.Dropped-l.Stats().Security.Dropped)
		})
	}
}

// TestEntryQueueChargeAfterBurst fills the general entry queue, with its dispatcher
// held, with records of a few fields just after a burst of records with many fields,
// whose slices went back to the pool: the memory held is at most what the queue counts.
func TestEntryQueueChargeAfterBurst(t *testing.T) {
	const capacity = 4096
	for _, n := range []int{1, 10, 24} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			hold := make(chan struct{})
			l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard, GeneralCapacity: capacity, holdGeneral: hold})
			if err != nil {
				t.Fatal(err)
			}
			defer giveUp(t, l)
			fields := make([]Field, n)
			for i := range fields {
				fields[i] = String("name", "www.example.com.")
			}
			base := heapInUse()
			// What a burst of records with many fields leaves in the pool.
			for range capacity {
				e := new(event)
				e.fields = make([]Field, 0, maxPooledFields)
				l.events.Put(e)
			}
			for range capacity {
				l.Log(TypeQuery, LevelInfo, "query", fields...)
			}
			if s := l.Stats().General; s.Dropped != 0 || s.Len != capacity {
				t.Fatalf("%+v, want %d records and none dropped", s, capacity)
			}
			held := heapInUse()
			charged := l.general.bytes.Load()
			grown := int64(held) - int64(base) //nolint:gosec // heap sizes fit in int64
			t.Logf("heap grew %d bytes, %d counted (%d each)", grown, charged, charged/capacity)
			const margin = 1 << 20
			if grown > charged+margin {
				t.Errorf("the queue holds %d bytes but counts %d", grown, charged)
			}
		})
	}
}

// TestFieldLimit checks that a record keeps at most MaxFields fields, marked as cut,
// and that unique keys cost at most about the square of the number of fields, even when
// every key is the same or the suffixes are taken.
func TestFieldLimit(t *testing.T) {
	same := make([]Field, 2000)
	for i := range same {
		same[i] = String("k", "v")
	}
	distinct := make([]Field, 2000)
	for i := range distinct {
		distinct[i] = Int(fmt.Sprintf("f%d", i), i)
	}
	taken := make([]Field, 0, MaxFields)
	for i := range MaxFields / 2 {
		taken = append(taken, String(fmt.Sprintf("k_%d", i+2), "literal"))
	}
	for len(taken) < MaxFields {
		taken = append(taken, String("k", "repeated"))
	}
	for name, c := range map[string]struct {
		fields []Field
		cut    bool
	}{
		"same key": {same, true}, "distinct keys": {distinct, true}, "suffixes taken": {taken, false},
		"exactly the limit": {same[:MaxFields], false},
	} {
		var enc encoder
		buf := enc.encode(nil, newEvent(TypeDebug, LevelDebug, time.Unix(0, 0), "m", c.fields...), "ns1", MaxRecordSize)
		checkUnique(t, buf)
		keys := objectKeys(t, buf)
		fields := len(keys) - len(reservedKeys) + 1 // time, level, type, msg, server
		if c.cut {
			fields--
			if keys[len(keys)-1] != "truncated" {
				t.Errorf("%s: not marked: %s", name, buf[len(buf)-60:])
			}
		} else if decode(t, string(buf))["truncated"] != nil {
			t.Errorf("%s: marked as cut", name)
		}
		if want := min(len(c.fields), MaxFields); fields != want {
			t.Errorf("%s: %d fields, want %d", name, fields, want)
		}
		if enc.compares > 2*MaxFields*MaxFields {
			t.Errorf("%s: %d key comparisons, more than %d", name, enc.compares, 2*MaxFields*MaxFields)
		}
		t.Logf("%s: %d key comparisons", name, enc.compares)
	}
}

// TestFieldLimitThroughLog checks that Log keeps only MaxFields fields in the entry
// queue, counts only those, and that the record written is marked as cut.
func TestFieldLimitThroughLog(t *testing.T) {
	out := newCollector()
	hold := make(chan struct{})
	l := mustNew(t, Options{Service: []Destination{DestStdout}, Stdout: out, holdGeneral: hold})
	fields := make([]Field, 1000)
	for i := range fields {
		fields[i] = Int(fmt.Sprintf("f%d", i), i)
	}
	l.Info("many", fields...)
	if got, want := l.general.bytes.Load(), eventSize("many", fitFields(nil, fields[:MaxFields])); got != want {
		t.Errorf("entry queue counts %d bytes, want %d", got, want)
	}
	close(hold)
	line := out.wait(t, 1)[0]
	m := decode(t, line)
	if m["truncated"] != true || m["f63"] == nil || m["f64"] != nil {
		t.Errorf("record %.200s", line)
	}
}

// TestQueueLimitsOfD0053 pins the capacities of specs/014 and the memory limits of
// D-0053 ("Tetos de memória por registro típico") with their literal values, not derived
// from the constants of the package, in a logger built with the defaults and the four
// destinations: 65536 and 4096 records in the entry queues, with 64 and 4 MiB; per
// destination, 8192 and 4096 records, with 8 and 4 MiB; 116 MiB in the worst case.
func TestQueueLimitsOfD0053(t *testing.T) {
	const mib = 1 << 20
	dir := t.TempDir()
	l := mustNew(t, Options{
		Service: []Destination{DestFile, DestSyslog, DestSyslogRemote, DestStdout},
		File:    FileOptions{Dir: dir},
		Syslog:  SyslogOptions{Path: filepath.Join(dir, "missing.sock")},
		Remote:  RemoteOptions{Address: "udp://127.0.0.1:9"},
		Stdout:  io.Discard,
	})
	defer shutdown(t, l, waitTimeout)
	type limits struct {
		records int
		memory  int64
	}
	check := func(name string, got, want limits) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %d records and %d bytes, want %d records and %d bytes", name, got.records, got.memory, want.records, want.memory)
		}
	}
	check("general queue", limits{cap(l.general.ch), l.general.limit}, limits{65536, 64 * mib})
	check("security queue", limits{cap(l.security.ch), l.security.limit}, limits{4096, 4 * mib})
	if len(l.outputs) != 4 {
		t.Fatalf("%d destinations, want 4", len(l.outputs))
	}
	worst := l.general.limit + l.security.limit
	for _, o := range l.outputs {
		check(string(o.dest)+", general part", limits{cap(o.gen.ch), o.gen.limit}, limits{8192, 8 * mib})
		check(string(o.dest)+", security part", limits{cap(o.sec.ch), o.sec.limit}, limits{4096, 4 * mib})
		worst += o.gen.limit + o.sec.limit
	}
	if worst != 116*mib {
		t.Errorf("worst case %d bytes, want 116 MiB (64 + 4 + 4 × (8 + 4))", worst)
	}
	s := l.Stats()
	if s.General.Cap != 65536 || s.Security.Cap != 4096 {
		t.Errorf("entry capacities in Stats: %d and %d", s.General.Cap, s.Security.Cap)
	}
	for _, d := range s.Destinations {
		if d.Cap != 8192+4096 {
			t.Errorf("%s: capacity in Stats %d", d.Destination, d.Cap)
		}
	}
}
