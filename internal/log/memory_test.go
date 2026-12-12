package log

import (
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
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
	if stringSize(0) != 0 || keySize(7) != 7 || allocSize(0, true) != 0 {
		t.Errorf("empty string %d, key %d, empty block %d", stringSize(0), keySize(7), allocSize(0, true))
	}
}

// heapPattern is a way of building records, each with strings of its own, as the
// server does.
type heapPattern struct {
	name string
	msg  string
	make func(i int) []Field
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

func heapPatterns(t *testing.T) []heapPattern {
	cloned := func(f []Field) []Field {
		for i := range f {
			if f[i].str != "" {
				f[i].str = strings.Clone(f[i].str)
			}
		}
		return f
	}
	many := func(n, size int) func(int) []Field {
		return func(i int) []Field {
			f := make([]Field, n)
			for j := range f {
				f[j] = String(manyKeys[j], numbered(size, i+j))
			}
			return f
		}
	}
	line1024 := padLine(t, TypeQuery, "query", queryFields(0), 1024)
	return []heapPattern{
		{"typical query", "query", func(i int) []Field { return cloned(queryFields(i)) }},
		{"line of 1024 bytes", "query", func(int) []Field { return cloned(append([]Field(nil), line1024...)) }},
		{"1 field of 4097 bytes", "data", func(i int) []Field { return []Field{String("data", numbered(4097, i))} }},
		{"1 field of 8193 bytes", "data", func(i int) []Field { return []Field{String("data", numbered(8193, i))} }},
		{"1 field of 32769 bytes", "data", func(i int) []Field { return []Field{String("data", numbered(32769, i))} }},
		{"1 field of 60 KiB", "data", func(i int) []Field { return []Field{String("data", numbered(60<<10, i))} }},
		{"64 fields of 9 bytes", "many", many(64, 9)},
		{"64 fields of 17 bytes", "many", many(64, 17)},
		{"64 fields of 33 bytes", "many", many(64, 33)},
		{"10 fields of 65 bytes", "many", many(10, 65)},
	}
}

// fillEntryHeap fills the general entry queue of a logger with the given memory limit,
// its dispatcher held, with records of p until one is dropped, and returns the records
// taken, the bytes charged and the growth of the live heap.
func fillEntryHeap(t *testing.T, p heapPattern, memory int64) (int, int64, float64) {
	t.Helper()
	hold := make(chan struct{})
	l, err := New(Options{Query: []Destination{DestStdout}, Stdout: io.Discard, holdGeneral: hold, generalMemory: memory})
	if err != nil {
		t.Fatal(err)
	}
	defer giveUp(t, l)
	base := heapInUse()
	for i := 0; l.general.dropped.Load() == 0; i++ {
		if i > DefaultGeneralCapacity {
			t.Fatalf("%s: the queue took its whole capacity", p.name)
		}
		l.Log(TypeQuery, LevelInfo, p.msg, p.make(i)...)
	}
	n, charged := len(l.general.ch), l.general.bytes.Load()
	return n, charged, float64(heapInUse()) - float64(base)
}

// TestEntryChargeMatchesHeap fills the general entry queue, its dispatcher held, with
// records of each pattern of the review of task 024, until the memory limit drops one:
// the live heap, after a collection, grows by at most what the queue charges, plus a
// fixed margin for the runtime and the test. The limit is a quarter of production, so
// that the test is short; the charge per record does not depend on it. The pattern that
// was furthest from its charge is also checked at the limit of production.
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
		check(t, heapPattern{"1 field of 32769 bytes", "data", func(i int) []Field {
			return []Field{String("data", numbered(32769, i))}
		}}, GeneralQueueMemory)
	})
}

// chargeQueue is a queue of the table of charges in docs/logging.md, with the fields of
// the records it takes.
type chargeQueue struct {
	name     string
	typ      Type
	msg      string
	fields   []Field
	limit    int64
	capacity int
	output   bool
}

func chargeQueues() []chargeQueue {
	return []chargeQueue{
		{"general queue, query (10 fields)", TypeQuery, "query", queryFields(0), GeneralQueueMemory, DefaultGeneralCapacity, false},
		{"security queue, 10 fields", TypeSecurity, "login failed", securityFields(0), SecurityQueueMemory, DefaultSecurityCapacity, false},
		{"security queue, login (6 fields)", TypeSecurity, "login failed", loginFields(0), SecurityQueueMemory, DefaultSecurityCapacity, false},
		{"destination, general part", TypeQuery, "query", queryFields(0), OutputQueueMemory, DefaultOutputCapacity, true},
		{"destination, security part", TypeSecurity, "login failed", loginFields(0), OutputSecurityMemory, DefaultSecurityCapacity, true},
	}
}

// charge returns the bytes q charges for its record padded to a line of line bytes.
func (q chargeQueue) charge(t *testing.T, line int) int64 {
	f := padLine(t, q.typ, q.msg, q.fields, line)
	if q.output {
		return recordSize(newRecord(q.typ, LevelInfo, time.Unix(0, 0), q.msg, f...))
	}
	return eventSize(q.msg, fitFields(nil, f))
}

// takes returns how many records of size bytes q takes.
func (q chargeQueue) takes(size int64) int64 { return min(int64(q.capacity), q.limit/size) }

// thousands writes n with a comma between groups of three digits.
func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// docLines are the lines of docs/logging.md about the memory charged per record,
// computed from the code: the table of charges, a row per line size, and the largest
// line with which each queue takes its whole capacity.
func docLines(t *testing.T) []string {
	t.Helper()
	queues := chargeQueues()
	var lines []string
	for _, line := range []int{typicalLineSize, 512, 600, 700, 800, 896, 1024} {
		row := fmt.Sprintf("| %s bytes |", thousands(int64(line)))
		for i, q := range queues {
			if i == len(queues)-1 {
				break // the two parts of a destination charge the same
			}
			n := q.charge(t, line)
			if q.output {
				row += fmt.Sprintf(" %s: %s and %s |", thousands(n), thousands(q.takes(n)), thousands(queues[i+1].takes(n)))
			} else {
				row += fmt.Sprintf(" %s: %s |", thousands(n), thousands(q.takes(n)))
			}
		}
		lines = append(lines, row)
	}
	for _, q := range queues {
		largest := 0
		for line := encodedSize(q.typ, q.msg, q.fields); line <= 2048; line++ {
			if q.charge(t, line)*int64(q.capacity) <= q.limit {
				largest = line
			}
		}
		lines = append(lines, fmt.Sprintf("| %s | %s bytes |", q.name, thousands(int64(largest))))
	}
	for _, q := range []chargeQueue{queues[0], queues[2]} {
		line := encodedSize(q.typ, q.msg, q.fields)
		in := eventSize(q.msg, fitFields(nil, q.fields))
		out := recordSize(newRecord(q.typ, LevelInfo, time.Unix(0, 0), q.msg, q.fields...))
		lines = append(lines, fmt.Sprintf("a line of %s bytes, charged %s bytes in its entry queue and %s in a destination", thousands(int64(line)), thousands(in), thousands(out)))
	}
	return lines
}

// TestTypicalRecordFitsEveryQueue checks the rule of D-0053 by the charges: the typical
// record, a line of typicalLineSize bytes with typicalFields fields, lets each of the
// four queues take its whole capacity within its memory limit; the capacity tests fill
// the queues with it. It also checks that docs/logging.md shows the charges as the code
// computes them.
func TestTypicalRecordFitsEveryQueue(t *testing.T) {
	for _, q := range chargeQueues() {
		if len(q.fields) != typicalFields && !q.output {
			continue
		}
		n := q.charge(t, typicalLineSize)
		t.Logf("%s: the typical record is charged %d bytes", q.name, n)
		if n*int64(q.capacity) > q.limit {
			t.Errorf("%s: the typical record, charged %d bytes, does not let the queue take its capacity", q.name, n)
		}
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "logging.md"))
	if err != nil {
		t.Fatal(err)
	}
	// Sentences may be wrapped: spaces and line breaks count as one space.
	doc := strings.Join(strings.Fields(string(data)), " ")
	for _, line := range docLines(t) {
		t.Log(line)
		if !strings.Contains(doc, line) {
			t.Errorf("docs/logging.md does not show %q", line)
		}
	}
}
