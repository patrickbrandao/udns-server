package server

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// ErrNoMemory means that the signatures of a zone would take more memory than the server may use. The error that
// wraps it has the numbers.
var ErrNoMemory = errors.New("the signatures of the zone need more memory than the server has")

// memory keeps the signatures within what the process may use. They are most of what a large zone takes, and
// the system ends a process that goes over its limit, with all the other zones, and again in each start. So what
// they need is counted before the first one is made, and a zone that does not fit is not signed.
type memory struct {
	// limit is how much may be in use, or zero without a limit.
	limit int64
	// inUse returns how much is, after a collection of the garbage if collect.
	inUse func(collect bool) int64
	now   func() time.Time

	mu sync.Mutex
	// used is what was in use at the time at, with what was given since.
	used int64
	at   time.Time
	// edits has what each signed zone needs while it is made again (editMemory). Only one is at a time.
	edits map[store.Key]int64
}

// Numbers of memory.
const (
	// recordMemory is about what it takes, for each name of a zone, to make the zone again after an edit, besides
	// what is of DNSSEC.
	recordMemory = 400
	// measureAgain is how old the measure of what is in use may be when a lot is asked for, or when there seems
	// to be no room, and measureLater for any other request.
	measureAgain, measureLater = time.Second, time.Minute
	// largePart is the part of the limit that is a lot.
	largePart = 64
)

func newMemory(limit int64, now func() time.Time) *memory {
	return &memory{limit: limit, inUse: heapInUse, now: now, edits: map[store.Key]int64{}}
}

// heapInUse is memory.inUse. To collect takes some 50 ms with 100 MiB in use, while the queries go on.
func heapInUse(collect bool) int64 {
	if collect {
		runtime.GC()
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64((m.HeapAlloc + m.Sys - m.HeapSys) & (1<<63 - 1))
}

// editMemory is about what it takes for a moment to make a signed zone again after an edit: all but the signatures,
// and their places twice.
func editMemory(zone *dns.Zone, size dnssec.Size) int64 {
	return int64(zone.NumNames())*recordMemory + size.Index() + int64(size.Signatures())*dnssec.PlaceSize
}

// request is what a zone needs.
type request struct {
	zone store.Key
	more int64 // than now, from then on
	edit int64 // editMemory
	// pending is what was given to other zones that are still being signed, and that they do not use yet.
	pending int64
	// keep is for what the server already did: a zone that was signed before the server started, or one that only gets
	// a few records more.
	keep bool
}

// take gives memory to a zone, or returns an error that wraps ErrNoMemory.
//
// The limit is of five eighths of the one of the container, where the rest is for what Go does not count. What was already
// done may go a fifth beyond it, which is still far from the end. So a zone that could be signed still can when
// the server starts again, although other zones grew meanwhile.
func (m *memory) take(r request) error {
	if m.limit == 0 {
		return nil
	}
	limit := m.limit
	if r.keep {
		limit += limit / 5
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	edit := r.edit
	for k, other := range m.edits {
		if k != r.zone {
			edit = max(edit, other)
		}
	}
	fits := func() bool { return m.used+r.pending+r.more+edit <= limit }
	age := m.now().Sub(m.at).Abs() // the clock may go back
	if age >= measureLater {
		m.used = m.inUse(false) // with garbage, so it is at most that
	}
	if age >= measureAgain && (r.more >= m.limit/largePart || !fits()) {
		m.used = m.inUse(true)
		age = measureLater
	}
	if age >= measureLater {
		m.at = m.now()
	}
	if !fits() {
		return fmt.Errorf("%w: they need %d MiB, and the edits %d MiB, with %d MiB in use, and the limit is of %d MiB; give the server more "+
			"memory or, in a zone of ip6.arpa, use NSEC, which takes much less than NSEC3", ErrNoMemory, mib(r.more), mib(edit), mib(m.used+r.pending), mib(limit))
	}
	m.used += r.more
	m.edits[r.zone] = r.edit
	return nil
}

// add tells that n bytes more are in use, or less.
func (m *memory) add(n int64) {
	m.mu.Lock()
	m.used += n
	m.mu.Unlock()
}

// keep says what the edits of a signed zone need.
func (m *memory) keep(zone store.Key, edit int64) {
	m.mu.Lock()
	m.edits[zone] = edit
	m.mu.Unlock()
}

// forget forgets the zones that are no longer signed.
func (m *memory) forget(gone func(store.Key) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.edits {
		if gone(k) {
			delete(m.edits, k)
		}
	}
}

// makeRoom collects the garbage if there is no room for an edit otherwise. Go collects it while the edit goes on,
// and one edit after another may take the process far beyond the limit, which is not a hard one.
func (m *memory) makeRoom(edit int64) {
	if edit >= m.limit/largePart && m.limit != 0 && m.inUse(false)+edit > m.limit {
		m.inUse(true)
	}
}

func mib(n int64) int64 { return (n + 1<<20 - 1) >> 20 }
