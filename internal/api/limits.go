package api

import (
	"container/list"
	"crypto/sha256"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// requestsPerSecond is the limit of specs/009 for each token, session or address.
	requestsPerSecond = 20
	// activeRequests is how many requests of one of them may be in progress, so that a client that sends its
	// bodies slowly does not take the memory of the others.
	activeRequests = 20
	// ratedClients bounds the memory of the limit: about 4 MB. Above it, the one that has been quiet for the
	// longest time is forgotten, and starts again from zero.
	ratedClients = 10_000
)

// rateKey is who a limit is for: the digest of a credential that is valid, or an address.
type rateKey [1 + sha256.Size]byte

func credentialKey(value string) (k rateKey) {
	sum := sha256.Sum256([]byte(value))
	copy(k[1:], sum[:])
	return k
}

// addressKey joins the addresses of an IPv6 /56, which usually are of one customer.
func addressKey(a netip.Addr) (k rateKey) {
	k[0] = 4
	if a.Is6() {
		k[0] = 6
		if p, err := a.Prefix(56); err == nil {
			a = p.Addr()
		}
	}
	copy(k[1:], a.AsSlice())
	return k
}

// rateLimiter lets requestsPerSecond requests of each key through in any interval of a second.
type rateLimiter struct {
	now func() time.Time

	mu    sync.Mutex
	keys  map[rateKey]*list.Element
	order *list.List // of *rated; the one seen last is in front
}

type rated struct {
	key rateKey
	// passed has the times of the last requests that went through, and next is where the oldest one is.
	passed  [requestsPerSecond]time.Time
	next    int
	active  int
	refused bool // the last request was refused
}

func newRateLimiter(now func() time.Time) *rateLimiter {
	return &rateLimiter{now: now, keys: map[rateKey]*list.Element{}, order: list.New()}
}

// verdict is what a limit says of a request.
type verdict struct {
	// done has to be called at the end of a request that goes on; it is nil for one that does not.
	done func()
	wait time.Duration // until another one goes through; zero when there are too many in progress
	// first: the one before it was not refused. The others of a flood are not worth a record each.
	first bool
}

func (l *rateLimiter) begin(k rateKey) verdict {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e := l.keys[k]
	if e == nil {
		if l.order.Len() >= ratedClients {
			last := l.order.Back()
			if r, ok := l.order.Remove(last).(*rated); ok {
				delete(l.keys, r.key)
			}
		}
		e = l.order.PushFront(&rated{key: k})
		l.keys[k] = e
	}
	l.order.MoveToFront(e)
	r, _ := e.Value.(*rated)
	oldest := r.passed[r.next]
	// A clock that goes back does not lock anybody out.
	wait := time.Second - now.Sub(oldest)
	if late := !oldest.IsZero() && wait > 0 && wait <= time.Second; late || r.active >= activeRequests {
		first := !r.refused
		r.refused = true
		if !late {
			wait = 0
		}
		return verdict{wait: wait, first: first}
	}
	r.refused = false
	r.passed[r.next], r.next = now, (r.next+1)%requestsPerSecond
	r.active++
	return verdict{done: func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		r.active--
	}}
}

// budget bounds the memory of the bodies that are being read and used.
type budget struct {
	limit int64
	used  atomic.Int64
}

// take reserves n bytes, or returns nil when there is no room.
func (b *budget) take(n int64) (free func()) {
	if b.used.Add(n) > b.limit {
		b.used.Add(-n)
		return nil
	}
	return func() { b.used.Add(-n) }
}

// maxLarge is how many requests that may hold a large part of a zone in memory are served at the same time. It keeps them from
// adding up without any limit, and is no limit of memory: up to 148 MB were measured for a single one, and a server may have
// 256 MB for everything.
const maxLarge = 4

// hold waits for a place among the large requests, while the client and the time of the request let it. What the request
// needs of the zone has to be read after it.
func (a *API) hold(r *request) (free func(), err error) {
	free = func() { <-a.large }
	select {
	case a.large <- struct{}{}:
		return free, nil
	default:
	}
	select {
	case a.large <- struct{}{}:
	case <-r.Done():
		return nil, r.Err()
	}
	// It may have taken long: the caller may have lost the zone, or another one may have its name.
	if err := a.findZone(r); err != nil {
		free()
		return nil, err
	}
	return free, nil
}
