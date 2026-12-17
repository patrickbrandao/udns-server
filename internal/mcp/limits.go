package mcp

import (
	"container/list"
	"crypto/sha256"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	// requestsPerSecond matches specs/009: 20 requests per second per token or address.
	requestsPerSecond = 20
	// activeRequests bounds simultaneous in-flight requests per token or address.
	activeRequests = 20
	// ratedClients bounds the memory of the rate limiter.
	ratedClients = 10_000
	// maxLarge bounds concurrent requests that may hold large zone data in memory.
	maxLarge = 4
)

type rateKey [1 + sha256.Size]byte

func credentialKey(value string) (k rateKey) {
	sum := sha256.Sum256([]byte(value))
	copy(k[1:], sum[:])
	return k
}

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

type rateLimiter struct {
	now func() time.Time

	mu    sync.Mutex
	keys  map[rateKey]*list.Element
	order *list.List
}

type rated struct {
	key     rateKey
	passed  [requestsPerSecond]time.Time
	next    int
	active  int
	refused bool
}

func newRateLimiter(now func() time.Time) *rateLimiter {
	return &rateLimiter{now: now, keys: map[rateKey]*list.Element{}, order: list.New()}
}

type verdict struct {
	done  func()
	wait  time.Duration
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

type budget struct {
	limit int64
	used  atomic.Int64
}

func (b *budget) take(n int64) func() {
	if b.used.Add(n) > b.limit {
		b.used.Add(-n)
		return nil
	}
	return func() { b.used.Add(-n) }
}

// hold waits for a slot among large requests. If waiting was required, it re-checks
// the caller's access and current role on rawZone so a revocation, role downgrade,
// or zone recreation during the wait is caught before proceeding.
func (s *Server) hold(r *request, rawZone string, minRole auth.Role, zone dns.Name, role auth.Role) (dns.Name, auth.Role, func(), error) {
	free := func() { <-s.large }
	select {
	case s.large <- struct{}{}:
		return zone, role, free, nil
	default:
	}
	select {
	case s.large <- struct{}{}:
	case <-r.Done():
		return dns.Name{}, "", nil, r.Err()
	}
	// Waiting may have taken long: the caller may have lost the zone, had their role
	// changed, or another zone may now have its name.
	zone, role, err := s.findZone(r, rawZone, minRole)
	if err != nil {
		free()
		return dns.Name{}, "", nil, err
	}
	return zone, role, free, nil
}
