package server

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestHeapInUse(t *testing.T) {
	const size = 32 << 20
	before := heapInUse(true)
	block := make([]byte, size)
	with := heapInUse(true) - before
	runtime.KeepAlive(block)
	after := heapInUse(true) - before
	if with < size*9/10 || with > size*11/10 || after > size/10 {
		t.Errorf("%d with a block of %d, and %d without it", with, size, after)
	}
}

func TestMemory(t *testing.T) {
	const mega = 1 << 20
	a, b := store.ZoneKey(name(t, "a.test")), store.ZoneKey(name(t, "b.test"))
	clock := sharedClock{t: time.Unix(1e9, 0)}
	used, collected := int64(50*mega), 0
	m := newMemory(100*mega, clock.now)
	m.inUse = func(collect bool) int64 {
		if collect {
			collected++
		}
		return used
	}
	try := func(what string, r request, fits bool, collections int) {
		t.Helper()
		collected = 0
		err := m.take(r)
		if (err == nil) != fits || err != nil && !errors.Is(err, ErrNoMemory) || collected != collections {
			t.Errorf("%s: %v, after %d collections", what, err, collected)
		}
	}
	try("the first one", request{zone: a, more: 10 * mega, edit: 20 * mega}, true, 1)
	// 60 in use, and 20 for the edits of a.
	try("not for the edits", request{zone: b, more: 21 * mega, edit: mega}, false, 0)
	try("just enough", request{zone: b, more: 20 * mega, edit: mega}, true, 0)
	try("nothing left", request{zone: b, more: 1, edit: mega}, false, 0)
	try("what was there before has a part more", request{zone: b, more: 20 * mega, edit: mega, keep: true}, true, 0)
	try("and no more than that", request{zone: b, more: 1, edit: mega, keep: true}, false, 0)
	clock.add(measureAgain)
	used = 80*mega - 10
	try("some was left meanwhile", request{zone: b, more: 10, edit: mega}, true, 1)
	clock.add(-time.Hour)
	used = 30 * mega
	try("a lot is measured again", request{zone: b, more: 10 * mega, edit: 40 * mega, pending: 20 * mega}, true, 1)
	try("what others were given counts", request{zone: b, more: 1, edit: 40 * mega, pending: 20*mega + 1}, false, 0)
	m.add(-5 * mega)
	try("some was not used", request{zone: b, more: 1, edit: 40 * mega, pending: 20 * mega}, true, 0)
	m.forget(func(k store.Key) bool { return k == b })
	try("the edits of a zone that went away", request{zone: a, more: 1, edit: mega, pending: 60 * mega}, true, 0)

	collected = 0
	m.makeRoom(mega)
	used = 60 * mega
	m.makeRoom(40 * mega)
	if collected != 0 {
		t.Errorf("%d collections with room", collected)
	}
	m.makeRoom(40*mega + 1)
	if collected != 1 {
		t.Errorf("%d collections without room", collected)
	}

	m.limit = 0
	try("no limit", request{zone: a, more: 1 << 50}, true, 0)
	m.makeRoom(1 << 50)
	if collected != 0 {
		t.Error("a collection without a limit")
	}
}

// needs returns what the signatures of a zone take, and what its edits do.
func (s *signing) needs(zone string, d dnssec.Denial, keys int) (more, edit int64) {
	s.t.Helper()
	z := s.Zones().Find(name(s.t, zone), dns.TypeSOA)
	public := make([]dnssec.PublicKey, keys)
	for i := range public {
		public[i] = testKey(s.t, 1+i).Public()
	}
	sets, err := dnssec.ApexSets(z.Name(), 300, d, public...)
	must(s.t, err)
	z = z.WithApexSets(sets...)
	size := dnssec.SizeOf(z, d, keys)
	return size.Memory(), editMemory(z, size)
}

func (s *signing) refused(what string, err error) {
	s.t.Helper()
	if !errors.Is(err, ErrNoMemory) || !errors.Is(err, store.ErrNotSigned) || !strings.Contains(fmt.Sprint(err), "MiB") {
		s.t.Errorf("%s: %v", what, err)
	}
}

func addresses(prefix string, n int, data ...string) map[string][]string {
	all := map[string][]string{}
	for i := range n {
		all[fmt.Sprint(prefix, i)] = data
	}
	return all
}

// TestNoMemory has a server without memory for all that is asked of it: it refuses what does not fit, and the
// rest goes on.
func TestNoMemory(t *testing.T) {
	const used = 1 << 20
	s := newSigning(t)
	s.zone("example", 100)
	more, edit := s.needs("example", dnssec.NSEC3, 1)
	s.used.Store(used)
	s.limit = used + more + edit - 1
	s.start(s.tuning())
	s.refused("enable", s.change("example", store.EnableDNSSEC))
	s.want("refused", s.ask("n0.example"), "NOERROR unsigned")
	if d, err := s.DNSSEC(store.ZoneKey(name(t, "example"))); err != nil || d.State != store.DNSSECUnsigned {
		t.Errorf("state %s after a refusal, %v", d.State, err)
	}

	// Enough for one key.
	s.limit++
	s.start(s.tuning())
	s.step("example", store.EnableDNSSEC)
	s.want("enabled", s.ask("n0.example", 2), "positive")
	s.step("example", store.ConfirmDS)
	s.refused("a second key", s.change("example", store.RollDNSSECKey))
	s.refused("the other denial", s.change("example", store.SetDenial))
	s.refused("a large edit", s.try(s.items("example", addresses("m", 200, "192.0.2.2"), dns.TypeA)...))
	s.want("after the refusals", s.ask("m1.example", 2), "no name")
	// A few records more go in what is kept for what the server already did.
	s.sets("example", addresses("a", 2, "192.0.2.2"), dns.TypeA)
	s.want("a small edit", s.ask("a1.example", 2), "positive")
	// They need only their own signatures, and not the list of all the others once more.
	s.used.Store(s.limit*6/5 - edit - 2500)
	s.clock.add(time.Minute)
	s.sets("example", addresses("new", 1, "192.0.2.2"), dns.TypeA)
	s.want("a small edit near the limit", s.ask("new0.example", 2), "positive")

	// Everything that makes the zone smaller, or leaves it as it is, goes in, whatever is in use.
	s.used.Store(100 * used)
	s.clock.add(time.Minute)
	s.refused("a small edit without memory", s.try(s.items("example", addresses("b", 1, "192.0.2.2"), dns.TypeA)...))
	s.sets("example", addresses("a", 2, "192.0.2.3"), dns.TypeA)
	s.sets("example", addresses("a", 1), dns.TypeA)
	s.want("a deletion", s.ask("a0.example", 2), "no name")
	s.want("the zone", s.ask("a1.example", 2), "positive")
	if len(s.NotSigned()) > 0 {
		t.Error(s.NotSigned())
	}

	// The edits of a zone that is not signed any more need nothing.
	k := store.ZoneKey(name(t, "example"))
	s.report()
	kept := s.memory.edits[k]
	item, err := s.Item(t.Context(), k)
	must(t, err)
	s.commit(store.EditItem{Key: k, Base: item.Version})
	s.report()
	if _, still := s.memory.edits[k]; still || kept == 0 {
		t.Errorf("%d for the edits of the zone, and still there after its end: %v", kept, still)
	}
}

// TestNoMemoryTwice has a change of all the zone, in what it takes the same memory, but together with what is in
// the answers.
func TestNoMemoryTwice(t *testing.T) {
	const used = 1 << 20
	s := newSigning(t)
	s.zone("example", 1000-3)
	more, edit := s.needs("example", dnssec.NSEC3, 1)
	s.used.Store(used)
	s.limit = used + more + edit
	s.start(s.tuning())
	s.step("example", store.EnableDNSSEC)
	s.signedSoon()
	soa := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 61"}}, dns.TypeSOA)
	s.refused("another TTL of the proof", s.try(soa...))
	s.used.Store(used - more)
	s.clock.add(time.Minute)
	must(t, s.try(soa...))
	s.signedSoon()
	s.want("another TTL of the proof", s.ask("no.example", 1), "no name")
}

// TestNoMemoryAtStart has zones that fit when they were signed, and do not any more when the server starts.
func TestNoMemoryAtStart(t *testing.T) {
	s := newSigning(t)
	for i, zone := range []string{"small.test", "large.test", "other.test"} {
		s.zone(zone, []int{10, 300, 200}[i])
		s.step(zone, store.EnableDNSSEC)
		if zone != "other.test" {
			s.step(zone, store.ConfirmDS)
		}
	}
	more, edit := s.needs("small.test", dnssec.NSEC3, 1)
	s.limit = more + edit
	s.start(s.tuning())
	s.want("a small zone", s.ask("n0.small.test", 1), "positive")
	s.want("with a DS", s.ask("n0.large.test"), "SERVFAIL")
	s.want("without a DS", s.ask("n0.other.test"), "NOERROR unsigned")
	for _, zone := range []string{"large.test", "other.test"} {
		if !s.logged("error a zone is not signed as it should be", zone, ErrNoMemory.Error()) {
			t.Errorf("%s is not in the log: %s", zone, s.log.lines)
		}
	}
	// The other edits of these zones go in, and so they can be made smaller.
	s.set("large.test", "new", dns.TypeA, "192.0.2.2")

	// Room is found without anybody asking again.
	s.used.Store(-1 << 20)
	s.clock.add(time.Minute)
	s.check(t.Context())
	s.want("with memory", s.ask("new.large.test", 2), "positive")
	s.want("without a DS, with memory", s.ask("n0.other.test", 3), "positive")

	// What was signed before may use a part more than what is new.
	more, edit = 0, 0
	for _, z := range []string{"small.test", "large.test", "other.test"} {
		m, e := s.needs(z, dnssec.NSEC3, 1)
		more, edit = more+m, max(edit, e)
	}
	s.used.Store(0)
	s.limit = (more+edit)*5/6 - 6
	s.restart(s.tuning())
	if len(s.NotSigned()) == 0 {
		t.Error("the part that is kept has no end")
	}
	s.limit += 12
	s.restart(s.tuning())
	if len(s.NotSigned()) > 0 {
		t.Error(s.NotSigned())
	}
	// Once signed, a zone is like the others.
	s.used.Store(s.limit - edit)
	s.clock.add(time.Minute)
	s.refused("a new key", s.change("small.test", store.RollDNSSECKey))
}

// TestNoMemoryApart has two zones being signed at the same time, and the memory of one and a half.
func TestNoMemoryApart(t *testing.T) {
	const used = 1 << 20
	s := newSigning(t)
	s.zone("a.test", 200)
	s.zone("b.test", 200)
	more, edit := s.needs("a.test", dnssec.NSEC, 1)
	s.used.Store(used)
	s.limit = used + more + more/2 + edit
	tun := s.tuning()
	tun.inline = 20
	s.start(tun)
	s.slices.Store(3)
	s.step("a.test", store.EnableDNSSEC)
	for range 3 {
		s.refused("a second zone", s.change("b.test", store.EnableDNSSEC))
		s.clock.add(time.Minute) // and then it looks again
	}
	s.signedSoon()
	s.want("the first zone", s.ask("n0.a.test", 1), "positive")
}

// TestMemoryGiven follows what a zone that is signed apart was given, from when it is all still to be used.
func TestMemoryGiven(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 200)
	more, _ := s.needs("example", dnssec.NSEC3, 1)
	s.limit = 1 << 30
	tun := s.tuning()
	tun.inline = 20
	s.start(tun)
	s.slices.Store(0)
	given := func() (used, pending int64) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, a := range s.apart {
			pending += a.pending
		}
		s.memory.mu.Lock()
		defer s.memory.mu.Unlock()
		return s.memory.used, pending
	}
	s.step("example", store.EnableDNSSEC)
	if used, pending := given(); used+pending != more || pending < more/2 {
		t.Errorf("%d in use and %d to be used, want %d", used, pending, more)
	}
	s.slices.Store(5)
	eventually(t, "five slices", func() bool { return s.slices.Load() <= 0 })
	s.signedSoon()
	if used, pending := given(); used != more || pending != 0 {
		t.Errorf("signed: %d in use and %d to be used, want %d", used, pending, more)
	}
}
