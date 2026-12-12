package log

import (
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// allocatedEach returns the bytes the allocator handed out for each of n objects made by
// build(i): the least of three runs, so that allocations by other goroutines, such as
// those of an earlier test still finishing, do not count. The objects are kept until the
// measure ends, so that none is freed in between.
func allocatedEach[T any](n int, build func(i int) T) float64 {
	keep := make([]T, n)
	least := uint64(math.MaxUint64)
	for range 3 {
		clear(keep)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for i := range keep {
			keep[i] = build(i)
		}
		runtime.ReadMemStats(&after)
		least = min(least, after.TotalAlloc-before.TotalAlloc)
	}
	runtime.KeepAlive(keep)
	return float64(least) / float64(n)
}

// TestAllocSizeMatchesAllocator checks allocSize against the allocator in use: the
// capacity append gives to a new slice, which fills its block, and the bytes handed out
// for blocks with and without pointers, around the size classes, the header and the
// pages.
func TestAllocSizeMatchesAllocator(t *testing.T) {
	for n := 1; n <= 2*MaxRecordSize; n += 1 + n/512 {
		if got := cap(append([]byte(nil), make([]byte, n)...)); int64(got) != allocSize(n, false) {
			t.Fatalf("%d bytes: append gives a capacity of %d, allocSize %d", n, got, allocSize(n, false))
		}
	}
	for k := 1; k <= 700; k++ {
		c := cap(append([]Field(nil), make([]Field, k)...))
		if allocSize(c*fieldSize, true) != allocSize(k*fieldSize, true) || allocSize((c+1)*fieldSize, true) == allocSize(c*fieldSize, true) {
			t.Fatalf("%d fields: capacity %d does not fill the block of %d bytes", k, c, allocSize(k*fieldSize, true))
		}
	}
	check := func(name string, got float64, want int64) {
		t.Helper()
		t.Logf("%s: %.1f bytes handed out each, %d charged", name, got, want)
		if math.Abs(got-float64(want)) > float64(want)/100+8 {
			t.Errorf("%s: the allocator hands out %.1f bytes each, allocSize says %d", name, got, want)
		}
	}
	for _, n := range []int{16, 17, 100, 513, 1000, 4097, 8193, 32760, 32769, 61440} {
		count := max(64, 1<<22/n)
		check(fmt.Sprintf("%d bytes without pointers", n), allocatedEach(count, func(int) []byte { return make([]byte, n) }), allocSize(n, false))
	}
	for _, k := range []int{1, 9, 10, 11, 64, 585, 600} {
		count := max(64, 1<<22/(k*fieldSize))
		check(fmt.Sprintf("%d fields", k), allocatedEach(count, func(int) []Field { return make([]Field, k) }), allocSize(k*fieldSize, true))
	}
	check("event", allocatedEach(4096, func(int) *event { return new(event) }), eventMemory)
	check("record", allocatedEach(4096, func(int) *record { return new(record) }), recordMemory)
	// A short string takes at most a shared block of tinyAlloc bytes.
	for n := 1; n < tinyAlloc; n++ {
		s := strings.Repeat("s", n)
		if got := allocatedEach(4096, func(int) string { return strings.Clone(s) }); got > float64(stringSize(n))+1 {
			t.Errorf("strings of %d bytes: %.1f bytes handed out each, %d charged", n, got, stringSize(n))
		}
	}
	// Blocks of pointers around the largest size class, where the header moves a block to
	// whole pages.
	for _, k := range []int{63, 64, 65, 4094, 4095, 4096, 4097} {
		count := max(64, 1<<20/(k*8))
		check(fmt.Sprintf("%d pointers", k), allocatedEach(count, func(int) []*byte { return make([]*byte, k) }), allocSize(k*8, true))
	}
	if stringSize(0) != 0 || allocSize(0, true) != 0 {
		t.Errorf("empty string %d, empty block %d", stringSize(0), allocSize(0, true))
	}
}

// TestFieldSliceCharge checks the charge of the slice of fields of a record against the
// allocator: by its capacity, which a pooled slice may have above its length, and as a
// block of pointers, which has a header above 512 bytes (16 fields take 896 bytes, a
// block of 1024 with the header).
func TestFieldSliceCharge(t *testing.T) {
	for _, c := range []struct{ n, c int }{{1, 1}, {9, 10}, {15, 18}, {16, 16}, {16, 18}, {64, 64}} {
		fields := make([]Field, c.n, c.c)
		charged := eventSize("", fields) - eventMemory - stringSize(textSize("", fields))
		got := allocatedEach(4096, func(int) []Field { return make([]Field, c.n, c.c) })
		t.Logf("%d fields, capacity %d: %.1f bytes handed out, %d charged", c.n, c.c, got, charged)
		if math.Abs(got-float64(charged)) > float64(charged)/100+8 {
			t.Errorf("%d fields, capacity %d: the allocator hands out %.1f bytes, %d charged", c.n, c.c, got, charged)
		}
	}
}

// heapPattern is a way of building records, as the server does. capacity, when not zero,
// is the capacity of the queue: patterns that cost more to build fill fewer records,
// enough for the heap to show what each would hold above its charge (2 MiB or more, above
// the margin of the test).
type heapPattern struct {
	name     string
	capacity int
	make     func(i int) (string, []Field)
}

// numbered returns a string of n bytes that starts with i, made for the record.
func numbered(n, i int) string {
	b := []byte(strings.Repeat("v", n))
	copy(b, fmt.Sprintf("%07d", i%10000000))
	return string(b[:n])
}

// manyKeys are the keys of the patterns with many fields: names written in the code.
var manyKeys = func() []string {
	k := make([]string, MaxFields)
	for i := range k {
		k[i] = fmt.Sprintf("f%02d", i)
	}
	return k
}()

// heapPatterns are the patterns of the reviews of tasks 024 and 033: records with texts of
// their own, and records whose texts are part of a larger block of the caller, such as a
// name in a packet (D-0053, "Textos dos registros de log"), or whose keys are built at run
// time.
func heapPatterns(t *testing.T) []heapPattern {
	cloned := func(f []Field) []Field {
		for i := range f {
			if f[i].str != "" {
				f[i].str = strings.Clone(f[i].str)
			}
		}
		return f
	}
	many := func(n, size int) func(int) (string, []Field) {
		return func(i int) (string, []Field) {
			f := make([]Field, n)
			for j := range f {
				f[j] = String(manyKeys[j], numbered(size, i+j))
			}
			return "many", f
		}
	}
	one := func(n int) func(int) (string, []Field) {
		return func(i int) (string, []Field) { return "data", []Field{String("data", numbered(n, i))} }
	}
	// part returns a pattern whose record holds 10 bytes of a block of n bytes, built for
	// it, as its value, as its message or as two values.
	part := func(n int, how string) func(int) (string, []Field) {
		return func(i int) (string, []Field) {
			s := numbered(n, i)
			switch how {
			case "message":
				return s[10:20], nil
			case "two":
				return "m", []Field{String("name", s[0:20]), String("zone", s[5:20])}
			}
			return "m", []Field{String("data", s[10:20])}
		}
	}
	line1024 := padLine(t, TypeQuery, "query", queryFields(0), 1024)
	return []heapPattern{
		{"typical query", 0, func(i int) (string, []Field) { return "query", cloned(queryFields(i)) }},
		{"line of 1024 bytes", 0, func(int) (string, []Field) { return "query", cloned(append([]Field(nil), line1024...)) }},
		{"1 field of 4097 bytes", 0, one(4097)},
		{"1 field of 8193 bytes", 0, one(8193)},
		{"1 field of 32769 bytes", 0, one(32769)},
		{"1 field of 60 KiB", 0, one(60 << 10)},
		{"1 field of 1 MiB", 16, one(1 << 20)},
		// A value under a key that names a secret, without a verdict stored (the dispatcher
		// is held): Log decides the key, and neither keeps nor charges the value.
		{"secret of 1 MiB, then fields", 64, func(i int) (string, []Field) {
			return "login failed", []Field{String("password", numbered(1<<20, i)), String("user", "alice"), String("data", numbered(70000, i))}
		}},
		{"64 fields of 9 bytes", 0, many(64, 9)},
		{"64 fields of 17 bytes", 0, many(64, 17)},
		{"64 fields of 33 bytes", 0, many(64, 33)},
		{"10 fields of 65 bytes", 0, many(10, 65)},
		{"10 bytes of a block of 4 KiB", 1024, part(4<<10, "value")},
		{"10 bytes of a block of 64 KiB", 64, part(64<<10, "value")},
		{"10 bytes of a block of 1 MiB", 8, part(1<<20, "value")},
		{"message of 10 bytes of a block of 1 MiB", 8, part(1<<20, "message")},
		{"two values of a block of 512 bytes", 4096, part(512, "two")},
		{"Builder of 513 bytes with room for 1024", 8192, func(i int) (string, []Field) {
			var b strings.Builder
			b.Grow(1024)
			b.WriteString(numbered(513, i))
			return "m", []Field{String("data", b.String())}
		}},
		{"Builder grown byte by byte to 600", 8192, func(i int) (string, []Field) {
			var b strings.Builder
			for j := range 600 {
				b.WriteByte("abcdefghijklmnopqrstuvwxyz"[(i+j)%26])
			}
			return "m", []Field{String("data", b.String())}
		}},
		{"64 keys of 9 bytes built at run time", 2048, func(i int) (string, []Field) {
			f := make([]Field, 64)
			for j := range f {
				f[j] = Int(numbered(9, i*64+j), 1)
			}
			return "m", f
		}},
		{"key of 33 bytes of a block of 64 KiB", 64, func(i int) (string, []Field) {
			return "m", []Field{Int(numbered(64<<10, i)[:33], 1)}
		}},
	}
}

// fillEntryHeap fills the general entry queue of a logger with the given memory limit,
// its dispatcher held, with records of p until one is dropped or the capacity of p is
// reached, and returns the records taken, the bytes charged and the growth of the live
// heap.
func fillEntryHeap(t *testing.T, p heapPattern, memory int64) (int, int64, float64) {
	t.Helper()
	hold := make(chan struct{})
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard, holdGeneral: hold, generalMemory: memory, GeneralCapacity: p.capacity})
	if err != nil {
		t.Fatal(err)
	}
	defer giveUp(t, l)
	base := heapInUse()
	for i := 0; l.general.dropped.Load() == 0 && len(l.general.ch) < cap(l.general.ch); i++ {
		msg, f := p.make(i)
		l.Log(TypeQuery, LevelInfo, msg, f...)
	}
	if p.capacity == 0 && l.general.dropped.Load() == 0 {
		t.Fatalf("%s: the queue took its whole capacity", p.name)
	}
	n, charged := len(l.general.ch), l.general.bytes.Load()
	return n, charged, float64(heapInUse()) - float64(base)
}

// TestEntryChargeMatchesHeap fills the general entry queue, its dispatcher held, with
// records of each pattern, until the memory limit drops one or the capacity of the
// pattern is reached: the live heap, after a collection, grows by at most what the queue
// charges, plus a fixed margin for the runtime and the test. The limit is a quarter of
// production, so that the test is short; the charge per record does not depend on it. The
// pattern that was furthest from its charge is also checked at the limit of production.
func TestEntryChargeMatchesHeap(t *testing.T) {
	const margin = 1 << 20
	check := func(t *testing.T, p heapPattern, memory int64) {
		t.Helper()
		n, charged, grown := fillEntryHeap(t, p, memory)
		t.Logf("%d records, %d bytes charged (%d each); heap grew %.0f bytes, %.3f times the charge",
			n, charged, charged/int64(max(n, 1)), grown, grown/float64(charged))
		if grown > float64(charged+margin) {
			t.Errorf("the queue holds %.0f bytes but charges %d", grown, charged)
		}
	}
	for _, p := range heapPatterns(t) {
		t.Run(p.name, func(t *testing.T) { check(t, p, GeneralQueueMemory/4) })
	}
	t.Run("production/1 field of 32769 bytes", func(t *testing.T) {
		check(t, heapPattern{"1 field of 32769 bytes", 0, func(i int) (string, []Field) {
			return "data", []Field{String("data", numbered(32769, i))}
		}}, GeneralQueueMemory)
	})
}

// typicalRow is a record of the table of charges in docs/logging.md: a query with a name
// of a given length, or the login, with the queues it goes through.
type typicalRow struct {
	name   string
	typ    Type
	msg    string
	fields []Field
	// The entry queue and the part of a destination of the record.
	entryLimit, outputLimit int64
	entryCap, outputCap     int
}

// typicalRows are the rows of the table of charges: queries with names of 64, 100 (the
// typical record, D-0053), 150 and 253 characters, the longest name, and the login.
func typicalRows() []typicalRow {
	var rows []typicalRow
	for _, n := range []int{64, typicalName, 150, 253} {
		rows = append(rows, typicalRow{fmt.Sprintf("query, name of %d characters", n), TypeQuery, "query", queryRecord(n, 0),
			GeneralQueueMemory, OutputQueueMemory, DefaultGeneralCapacity, DefaultOutputCapacity})
	}
	return append(rows, typicalRow{"failed login", TypeSecurity, "login failed", loginFields(0),
		SecurityQueueMemory, OutputSecurityMemory, DefaultSecurityCapacity, DefaultSecurityCapacity})
}

// charges returns the bytes the record of r is charged in its entry queue and in a
// destination, and the length of its line.
func (r typicalRow) charges() (line int, entry, output int64) {
	rec := newRecord(r.typ, LevelInfo, time.Unix(0, 0), r.msg, r.fields...)
	return len(rec.buf), eventSize(r.msg, fitFields(nil, r.fields)), recordSize(rec)
}

// takes returns how many records of size bytes a queue of this capacity and memory limit
// takes.
func takes(size, limit int64, capacity int) int64 { return min(int64(capacity), limit/size) }

// thousands writes n with a comma between groups of three digits.
func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// chargeTableHeader starts the table of charges in docs/logging.md.
const chargeTableHeader = "| Record | Line | Entry queue: charged, records taken | Destination: charged, records taken |"

// chargeTable returns the rows of the table of charges in docs/logging.md, computed from
// the code, and the longest name with which a query lets the general queue take its whole
// capacity.
func chargeTable() (rows []string, longest int) {
	for _, r := range typicalRows() {
		line, entry, output := r.charges()
		rows = append(rows, fmt.Sprintf("| %s | %s bytes | %s bytes: %s of %s | %s bytes: %s of %s |", r.name,
			thousands(int64(line)), thousands(entry), thousands(takes(entry, r.entryLimit, r.entryCap)), thousands(int64(r.entryCap)),
			thousands(output), thousands(takes(output, r.outputLimit, r.outputCap)), thousands(int64(r.outputCap))))
	}
	for n := len(typicalZone) + 2; n <= 253; n++ {
		f := queryRecord(n, 0)
		if eventSize("query", fitFields(nil, f))*DefaultGeneralCapacity <= GeneralQueueMemory {
			longest = n
		}
	}
	return rows, longest
}

// docTable returns the rows of the table of docs/logging.md that starts with header.
func docTable(t *testing.T, doc, header string) []string {
	t.Helper()
	lines := strings.Split(doc, "\n")
	for i, l := range lines {
		if l != header {
			continue
		}
		var rows []string
		for _, r := range lines[i+1:] {
			if !strings.HasPrefix(r, "|") {
				break
			}
			if !strings.HasPrefix(r, "|---") {
				rows = append(rows, r)
			}
		}
		return rows
	}
	t.Fatalf("docs/logging.md has no table %q", header)
	return nil
}

// readDoc returns docs/logging.md.
func readDoc(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "logging.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestTypicalRecordFitsEveryQueue checks the rule of D-0053 ("Registro típico") by the
// charges: the typical query, with a name of typicalName characters, and the login each
// let all four queues take their whole capacity within their memory limits; the capacity
// tests fill the queues with them. It also checks that the table of charges of
// docs/logging.md is the one the code computes, row by row, with no row more or less.
func TestTypicalRecordFitsEveryQueue(t *testing.T) {
	queues := []struct {
		name     string
		limit    int64
		capacity int
		output   bool
	}{
		{"general queue", GeneralQueueMemory, DefaultGeneralCapacity, false},
		{"security queue", SecurityQueueMemory, DefaultSecurityCapacity, false},
		{"destination, general part", OutputQueueMemory, DefaultOutputCapacity, true},
		{"destination, security part", OutputSecurityMemory, DefaultSecurityCapacity, true},
	}
	for _, r := range typicalRows() {
		if r.name != fmt.Sprintf("query, name of %d characters", typicalName) && r.typ != TypeSecurity {
			continue
		}
		line, entry, output := r.charges()
		t.Logf("%s: a line of %d bytes, %d bytes charged in an entry queue, %d in a destination", r.name, line, entry, output)
		for _, q := range queues {
			n := entry
			if q.output {
				n = output
			}
			if n*int64(q.capacity) > q.limit {
				t.Errorf("%s: %s, charged %d bytes, does not let the queue take its capacity", q.name, r.name, n)
			}
		}
	}
	doc := readDoc(t)
	rows, longest := chargeTable()
	if got := docTable(t, doc, chargeTableHeader); !slices.Equal(got, rows) {
		t.Errorf("docs/logging.md shows the table\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(rows, "\n"))
	}
	// Sentences may be wrapped: spaces and line breaks count as one space.
	text := strings.Join(strings.Fields(doc), " ")
	sentence := fmt.Sprintf("the general queue takes its whole capacity of queries with names of up to %d characters", longest)
	t.Log(sentence)
	if !strings.Contains(text, sentence) {
		t.Errorf("docs/logging.md does not say %q", sentence)
	}
}
