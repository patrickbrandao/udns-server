package auth

import (
	"container/list"
	"crypto/sha256"
	"net/netip"
	"sync"
	"time"
)

// Limits of failed logins (specs/010).
const (
	accountFailures = 5 // of an account and a network
	accountWindow   = 15 * time.Minute
	sourceFailures  = 50 // of a network
	sourceWindow    = time.Hour

	// sourceRunning is how many passwords of one network may be in the queue of the gate: the
	// others can still get in.
	sourceRunning = queueSize / 4
	// accountRunning is the same for one account, existing or not, from anywhere. The right passwords are no failures,
	// so without it who has an account and some addresses would fill the queue, and nobody else could get in.
	accountRunning = queueSize / 4

	// The tables have a limit, and the entry that has been without a new attempt for the longest time
	// leaves when one is full. To make a table forget a failure before its time, an attacker needs as many
	// others, each taking its turn in the gate, from hundreds of networks for the first table and from
	// as many networks as entries for the second one.
	maxPairs   = 32 << 10
	maxSources = 32 << 10
)

// limiter counts the failed logins, in memory. An attempt counts as a failure from when it begins
// until its result is known: simultaneous ones do not go over the limits.
type limiter struct {
	now   func() time.Time
	start time.Time

	mu      sync.Mutex
	pairs   counter // by account, existing or not, and network
	sources counter // by network
	// accounts is how many attempts of each account are in progress. What has none is not there.
	accounts map[counterKey]int
}

func newLimiter(now func() time.Time) *limiter {
	return &limiter{now: now, start: now(), accounts: map[counterKey]int{},
		pairs:   counter{limit: accountFailures, window: accountWindow, capacity: maxPairs, entries: map[counterKey]*list.Element{}},
		sources: counter{limit: sourceFailures, window: sourceWindow, capacity: maxSources, entries: map[counterKey]*list.Element{}}}
}

// attempt is a login in progress.
type attempt struct {
	limiter               *limiter
	pair, source, account counterKey
}

// begin returns a *WaitError if there were too many failures, and ErrBusy if there would be too
// many should the attempts in progress fail.
func (l *limiter) begin(account string, address netip.Addr) (attempt, error) {
	network := sourceNetwork(address)
	a := attempt{limiter: l, pair: keyOf(network + " " + account), source: keyOf(network), account: keyOf(account)}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().Sub(l.start)
	pair, source := l.pairs.find(a.pair, now), l.sources.find(a.source, now)
	if wait := max(l.pairs.wait(pair, now), l.sources.wait(source, now)); wait > 0 {
		return attempt{}, &WaitError{RetryAfter: wait}
	}
	if len(pair.failures)+pair.running >= accountFailures || len(source.failures)+source.running >= sourceFailures ||
		source.running >= sourceRunning || l.accounts[a.account] >= accountRunning {
		return attempt{}, ErrBusy
	}
	l.accounts[a.account]++
	pair.running++
	source.running++
	l.pairs.keep(pair)
	l.sources.keep(source)
	return a, nil
}

// end says how the attempt went. One that could not be checked did not fail.
func (a attempt) end(failed bool) {
	l := a.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().Sub(l.start)
	l.pairs.end(a.pair, now, failed)
	l.sources.end(a.source, now, failed)
	if l.accounts[a.account]--; l.accounts[a.account] <= 0 {
		delete(l.accounts, a.account)
	}
}

// sourceNetwork returns what counts as one source: an IPv4 address, or a /56 of IPv6, which is what
// one client gets, as in the limits of DNS (D-0053).
func sourceNetwork(address netip.Addr) string {
	address = address.Unmap().WithZone("")
	bits := address.BitLen()
	if address.Is6() {
		bits = 56
	}
	network, _ := address.Prefix(bits) // the zero value, if there is no address: all of these are one
	return network.String()
}

type counterKey [16]byte

// keyOf makes the keys of one size, whatever was typed as the name of the account.
func keyOf(s string) counterKey {
	sum := sha256.Sum256([]byte(s))
	return counterKey(sum[:16])
}

// counter has the last failures of each key. Once there are limit of them in window, nothing is accepted
// until window goes by after the last one.
type counter struct {
	limit    int
	window   time.Duration
	capacity int
	entries  map[counterKey]*list.Element // of *counted
	order    list.List                    // the one kept the longest time ago first
}

type counted struct {
	key      counterKey
	failures []time.Duration // since limiter.start, the oldest first
	running  int
}

// find returns the entry of a key without what is too old, or a new one, which is not in the table
// until keep.
func (c *counter) find(key counterKey, now time.Duration) *counted {
	for {
		first := c.order.Front()
		if first == nil {
			break
		}
		e := entryOf(first)
		c.expire(e, now)
		if len(e.failures)+e.running > 0 {
			break
		}
		c.remove(first)
	}
	if found := c.entries[key]; found != nil {
		e := entryOf(found)
		c.expire(e, now)
		return e
	}
	return &counted{key: key}
}

func (c *counter) expire(e *counted, now time.Duration) {
	old := 0
	for old < len(e.failures) && e.failures[old]+c.window <= now {
		old++
	}
	if len(e.failures) == c.limit && old < c.limit {
		return // the wait is from the last failure
	}
	e.failures = append(e.failures[:0], e.failures[old:]...)
}

func (c *counter) wait(e *counted, now time.Duration) time.Duration {
	if len(e.failures) < c.limit {
		return 0
	}
	return e.failures[c.limit-1] + c.window - now
}

func (c *counter) end(key counterKey, now time.Duration, failed bool) {
	e := c.find(key, now)
	e.running = max(e.running-1, 0) // the entry may have left meanwhile
	if failed && len(e.failures) < c.limit {
		e.failures = append(e.failures, now)
	}
	c.keep(e)
}

// keep puts in the table an entry that has something, and takes out one that has nothing.
func (c *counter) keep(e *counted) {
	found := c.entries[e.key]
	switch {
	case len(e.failures)+e.running == 0:
		if found != nil {
			c.remove(found)
		}
	case found != nil:
		c.order.MoveToBack(found)
	default:
		if len(c.entries) >= c.capacity {
			c.remove(c.order.Front())
		}
		c.entries[e.key] = c.order.PushBack(e)
	}
}

func (c *counter) remove(element *list.Element) {
	delete(c.entries, entryOf(element).key)
	c.order.Remove(element)
}

func entryOf(element *list.Element) *counted {
	e, _ := element.Value.(*counted)
	return e
}
