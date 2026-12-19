package server

import (
	"encoding/binary"
	"hash/maphash"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	limitSets = 8 << 10 // sets of the table
	limitWays = 8       // entries of each set
)

// verdict is what to do with an answer.
type verdict uint8

const (
	pass     verdict = iota // send it
	truncate                // send it without records and with TC
	drop                    // send nothing
)

// limiter limits the answers over UDP to the same network (specs/005), whose address may be forged
// to flood it: the ones that are equal, and all of them, since who knows many names needs few equal
// ones. Its memory is fixed.
type limiter struct {
	exempt []netip.Prefix
	now    func() time.Time
	start  time.Time
	seed   maphash.Seed // random, so that no one can choose the set
	equal  rateTable    // by network, name and response code
	all    rateTable    // by network

	truncated, dropped atomic.Uint64
}

// rateTable counts answers by the hash of what they have in common. When a set of the table is
// full, the entry nearest to being as good as new leaves. So a flood of forged sources, each with a
// few answers, does not make the table forget a source that is at its limit, and an entry never
// counts the answers of two sources.
type rateTable struct {
	interval time.Duration // between two answers at the limit; zero without a limit
	sets     []limitSet
}

type limitSet struct {
	mu      sync.Mutex
	entries [limitWays]limitEntry
}

type limitEntry struct {
	key uint64
	// full is when the source has its whole limit again, since limiter.start. Each answer puts
	// it one interval later.
	full time.Duration
	drop bool // the next answer over the limit
}

func newRateTable(rate int) rateTable {
	if rate <= 0 {
		return rateTable{}
	}
	return rateTable{interval: time.Second / time.Duration(rate), sets: make([]limitSet, limitSets)}
}

// newLimiter returns a limiter of equal answers and of all answers to a network in a second. Zero
// is no limit.
func newLimiter(equal, all int, exempt []netip.Prefix, now func() time.Time) *limiter {
	l := &limiter{now: now, start: now(), seed: maphash.MakeSeed(), equal: newRateTable(equal), all: newRateTable(all)}
	for _, p := range exempt {
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 { // the sources are compared as IPv4
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		l.exempt = append(l.exempt, p)
	}
	return l
}

// tsigCost returns how many rate-limit units a message that underwent TSIG verification costs.
// Without TSIG (tsigBytes <= 0) each answer costs 1 unit. With TSIG, verifying HMAC scales with
// message length (~1.3 us for 148 B up to ~47-84 us for 64 KB), so each signed request draws
// proportionally more from the per-network UDP rate budget.
func tsigCost(tsigBytes int) int {
	if tsigBytes <= 0 {
		return 1
	}
	return 2 + tsigBytes/512
}

// check counts an answer and says what to do with it. Over the limit, one answer has TC and the
// next one is not sent, so that a real client can go on over TCP.
//
// Each limit counts only the answers that it lets pass whole, and the limit of all answers sees only
// the ones that passed the other. So a flood of one name takes 20 answers of its network, and the
// other names still have the rest.
func (l *limiter) check(source netip.Addr, r *Reply) verdict {
	if l.isExempt(source) {
		return pass
	}
	now := l.now().Sub(l.start)
	cost := tsigCost(r.tsigBytes)
	if r.committedUpdate {
		if l.all.interval > 0 {
			l.all.chargeExtra(l.networkKey(source), now, cost)
		}
		return pass
	}
	v := pass
	if l.equal.interval > 0 {
		v = l.equal.countCost(l.key(source, r), now, cost)
	}
	if v == pass && l.all.interval > 0 {
		v = l.all.countCost(l.networkKey(source), now, cost)
	}
	switch v {
	case truncate:
		l.truncated.Add(1)
	case drop:
		l.dropped.Add(1)
	}
	return v
}

// checkPreCharged finishes UDP rate-limit accounting for a reply whose source already passed
// preAllow (with base cost 1). When preCharged is false it behaves identically to check.
// A committed DNS UPDATE reply is never truncated or dropped so the client always receives
// NOERROR after persistence (specs/013), while its TSIG cost is still charged to the
// per-network bucket so subsequent requests trip preAllow before committing.
func (l *limiter) checkPreCharged(source netip.Addr, r *Reply, preCharged bool) verdict {
	if l == nil {
		return pass
	}
	if !preCharged {
		return l.check(source, r)
	}
	now := l.now().Sub(l.start)
	cost := tsigCost(r.tsigBytes)
	if r.committedUpdate {
		if !l.isExempt(source) && l.all.interval > 0 && cost > 1 {
			l.all.chargeExtra(l.networkKey(source), now, cost-1)
		}
		return pass
	}
	v := pass
	if l.equal.interval > 0 {
		v = l.equal.countCost(l.key(source, r), now, cost)
	}
	if v != pass {
		if l.all.interval > 0 {
			if cost > 1 {
				l.all.chargeExtra(l.networkKey(source), now, cost-1)
			} else {
				l.all.refund(l.networkKey(source), now, 1)
			}
		}
		switch v {
		case truncate:
			l.truncated.Add(1)
		case drop:
			l.dropped.Add(1)
		}
		return v
	}
	if l.all.interval > 0 && cost > 1 {
		l.all.chargeExtra(l.networkKey(source), now, cost-1)
	}
	return pass
}

// countCost counts an answer of the given cost at the time now, since limiter.start.
func (t *rateTable) countCost(key uint64, now time.Duration, cost int) verdict {
	set := &t.sets[key%uint64(len(t.sets))]
	set.mu.Lock()
	defer set.mu.Unlock()
	e := &set.entries[0]
	for i := range set.entries {
		if c := &set.entries[i]; c.key == key {
			e = c
			break
		} else if c.full < e.full {
			e = c
		}
	}
	if e.key != key {
		*e = limitEntry{key: key}
	}
	e.full = max(e.full, now)
	if e.full-now <= time.Second-t.interval {
		e.full += time.Duration(cost) * t.interval
		return pass
	}
	e.drop = !e.drop
	if e.drop {
		return truncate
	}
	return drop
}

// key identifies the answers that are equal, to one network. The letters of the name may be in any
// case, which a client could change at will.
func (l *limiter) key(source netip.Addr, r *Reply) uint64 {
	var b [16 + 2 + dns.MaxNameLen]byte
	network := sourceNetwork(source, 24).Addr().As16()
	out := append(b[:0], network[:]...)
	out = binary.BigEndian.AppendUint16(out, uint16(r.RCode))
	at := len(out)
	out = r.Name.AppendWire(out)
	for i, c := range out[at:] { // no length byte is as high as a letter
		if 'A' <= c && c <= 'Z' {
			out[at+i] = c + 'a' - 'A'
		}
	}
	return maphash.Bytes(l.seed, out)
}

// sourceNetwork returns the network that counts as one source: for IPv6 a /56, which is what one
// customer gets, and for IPv4 as many bits as bits4.
func sourceNetwork(a netip.Addr, bits4 int) netip.Prefix {
	bits := 56
	if a.Is4() {
		bits = bits4
	}
	p, _ := a.Prefix(bits) // it only fails for an address that is not valid
	return p
}
