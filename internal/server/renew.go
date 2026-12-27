package server

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Times of the renewal of the signatures (specs/006).
const (
	// renewBefore is how long before the end of a signature it is made again.
	renewBefore = 7 * 24 * time.Hour
	// renewSpread is over how much time the signatures of all the zones are made again when they all end
	// together, as after the server started. From then on they end in as much time.
	renewSpread = 2 * 24 * time.Hour
	// renewNow is when there is no more time to spread. It only happens if the clock jumped, if the server was
	// suspended, or if a zone could not be signed for days.
	renewNow = 4 * 24 * time.Hour
	// renewCost is how many times as long as a renewal took the next one waits, at least.
	renewCost = 100
)

// Sizes of a renewal: the part of a zone that is made at once, and the least number of signatures. To put
// them in place takes the same time for one or for hundreds, and the edits wait for it.
const (
	renewPart  = 256
	renewLeast = 400
)

type renewalContextKey struct{}

func withRenewal(ctx context.Context, r *renewal) context.Context {
	return context.WithValue(ctx, renewalContextKey{}, r)
}

func renewalFromContext(ctx context.Context, zone store.Key) *renewal {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(renewalContextKey{}).(*renewal)
	if r != nil && r.zone == zone {
		return r
	}
	return nil
}

// renewal is a part of the signatures of a zone to be made again: see renew.
type renewal struct {
	zone     store.Key
	limit    int
	made     atomic.Int64 // what sign made synchronously
	deferred atomic.Int64 // what pure renewal deferred to s.apart
}

// renew makes again some signatures of the zone that has the ones that end first, if it is time. It reports
// whether there are others that cannot wait.
func (s *Signer) renew(ctx context.Context) (again bool) {
	s.renewMu.Lock()
	defer s.renewMu.Unlock()
	now, begin := s.tuning.now(), s.tuning.running()
	var zone store.Key
	var size int
	left, total := renewBefore, 0
	for _, z := range s.store.SecureZones() {
		signed := signedZone(z.Served)
		if signed == nil {
			continue
		}
		n := signed.Size().Signatures()
		total += n
		if begin < s.retry[z.Key] || s.isRenewingApart(z.Key) {
			continue
		}
		delete(s.retry, z.Key)
		if l := signed.TimeLeft(now); l < left {
			zone, size, left = z.Key, n, l
		}
	}
	urgent := left < renewNow
	if size == 0 || !urgent && begin < s.nextRenewal {
		return false
	}

	r := &renewal{zone: zone, limit: s.tuning.inline / 2}
	if !urgent {
		r.limit = min(r.limit, max(renewLeast, size/renewPart))
	}
	s.resign(withRenewal(ctx, r), zone)
	took := s.tuning.running() - begin
	work := r.made.Load() + r.deferred.Load()
	if work == 0 {
		// It could not be, and the reason is in the log (report). Meanwhile, the other zones go on.
		s.retry[zone] = begin + s.tuning.check
		return urgent
	}
	s.nextRenewal = begin + max(renewSpread*time.Duration(work)/time.Duration(total), took*renewCost)
	// The edits and the queries have as much time as it took.
	return urgent && s.tuning.sleep(took, ctx.Done())
}

// done takes note of what was made. Nil has no use for it.
func (r *renewal) done(n int) {
	if r != nil {
		r.made.Add(int64(n))
	}
}

// deferWork records a pure renewal that exceeded tuning.wait and was handed off to s.apart.
func (r *renewal) deferWork(n int) {
	if r != nil {
		r.deferred.Add(int64(n))
	}
}

// mark leaves the signatures of a renewal to be made again, and returns how many they are.
func (r *renewal) mark(signing *dnssec.Signing, now time.Time, inline int) int {
	if r == nil {
		return 0
	}
	missing := signing.Missing()
	signing.Renew(now, renewBefore, min(r.limit, max(0, inline-missing)))
	return signing.Missing() - missing
}
