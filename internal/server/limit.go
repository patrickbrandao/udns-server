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

// limiter limits the equal answers over UDP to the same network (specs/005), whose address may be
// forged to flood it. Its memory is fixed.
//
// The entries are in a table by the hash of what they count. When a set of the table is full, the
// entry nearest to being as good as new leaves. So a flood of forged sources, each with a few
// answers, does not make the table forget a source that is at its limit, and an entry never counts
// the answers of two sources.
type limiter struct {
	interval time.Duration // between two answers at the limit; zero without a limit
	exempt   []netip.Prefix
	now      func() time.Time
	start    time.Time
	seed     maphash.Seed // random, so that no one can choose the set
	sets     []limitSet

	truncated, dropped atomic.Uint64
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

func newLimiter(rate int, exempt []netip.Prefix, now func() time.Time) *limiter {
	l := &limiter{now: now, start: now(), seed: maphash.MakeSeed()}
	if rate <= 0 {
		return l
	}
	l.interval = time.Second / time.Duration(rate)
	l.sets = make([]limitSet, limitSets)
	for _, p := range exempt {
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 { // the sources are compared as IPv4
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		l.exempt = append(l.exempt, p)
	}
	return l
}

// check counts an answer and says what to do with it. Over the limit, one answer has TC and the
// next one is not sent, so that a real client can go on over TCP.
func (l *limiter) check(source netip.Addr, r *Reply) verdict {
	if l.interval == 0 {
		return pass
	}
	for _, p := range l.exempt {
		if p.Contains(source) {
			return pass
		}
	}
	key := l.key(source, r)
	now := l.now().Sub(l.start)
	set := &l.sets[key%uint64(len(l.sets))]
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
	if e.full-now <= time.Second-l.interval {
		e.full += l.interval
		return pass
	}
	e.drop = !e.drop
	if e.drop {
		l.truncated.Add(1)
		return truncate
	}
	l.dropped.Add(1)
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
