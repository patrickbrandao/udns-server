package server

import (
	"context"
	"errors"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// The steps of DNSSEC wait for the resolvers to forget what they have (specs/006). Each server counts its own
// waits, and only while it runs, with a clock that does not jump: the one of the system may be wrong, or be put
// right in the middle of a wait, and a step taken too early takes the zone away from everyone who checks it.
// What was counted is kept in the database, so a restart goes on from there, and at most counts a
// minute again.

// Group is what a Signer has to know of the other servers of its group (specs/008). Without one, the server is
// alone.
type Group interface {
	// Received reports whether this server has everything that each of the others had made until so long ago.
	Received(ago time.Duration) bool
	// Served returns for how long each of the others has had the key in all its answers of the zone: the
	// shortest of them.
	Served(zone store.Key, key string) time.Duration
}

const (
	// spareSigns is for how long a spare key still signs: somebody may have published its DS without saying it.
	spareSigns = store.DefaultDSTTL * time.Second
	// spareKept is for how long a spare key is kept (specs/004).
	spareKept = 30 * 24 * time.Hour
	// saveWaits is how often what was counted is kept in the database.
	saveWaits = time.Minute
)

// waitKey says what is waited for.
type waitKey struct {
	zone store.Key
	id   string
}

// wait is how much of a wait was counted.
type wait struct {
	elapsed, total time.Duration
	// counting is whether the time passes for it, since the last tend.
	counting bool
}

func keyWait(k *store.DNSSECKey) string { return "key/" + k.ID }

func dsWait(k *store.DNSSECKey) string {
	return "ds/" + k.ID + "/" + strconv.FormatInt(k.DS.At.UnixMilli(), 10)
}

func spareWait(k *store.DNSSECKey) string { return "spare/" + k.ID }

func duration(seconds uint32) time.Duration { return time.Duration(seconds) * time.Second }

// waitsForZone reports whether the resolvers have to forget the zone from before its key.
func waitsForZone(d *store.DNSSEC) bool {
	return d.Step == store.StepPublishDS || d.Step == store.StepReplaceDS
}

// waitsOf returns what a zone waits for.
//
// For the DS of a key, the time counts from when this server knew that its removal was confirmed. For what the zone
// answered before its new key, it counts while the answers have it: a zone that takes long to sign goes on without it
// after the request.
func waitsOf(z *store.SecureZone) map[string]wait {
	waits := map[string]wait{}
	for i := range z.DNSSEC.Keys {
		k := &z.DNSSEC.Keys[i]
		switch {
		case k.DS.State == store.DSRemoved:
			fact := k.DS
			if z.DNSSEC.State == store.DNSSECDisabling {
				fact.KeyTTL = max(fact.KeyTTL, soaTTL(z.Served)) // an edit may have made it longer since
			}
			waits[dsWait(k)] = wait{total: fact.Lasts(), counting: true}
		case k.Role == store.KeySpare:
			waits[spareWait(k)] = wait{total: spareKept, counting: true}
		}
	}
	if waitsForZone(&z.DNSSEC) {
		k := &z.DNSSEC.Keys[0]
		waits[keyWait(k)] = wait{total: duration(k.ZoneTTL), counting: signsWith(z.Served, k)}
	}
	return waits
}

// soaTTL returns the TTL of the SOA record of a zone, which the DNSKEY ones have too.
func soaTTL(zone *dns.Zone) uint32 {
	if soa := zone.Lookup(zone.Name(), dns.TypeSOA); soa.Kind == dns.Found {
		return soa.Set.TTL
	}
	return 0
}

// signsWith reports whether a zone is signed with a key.
func signsWith(zone *dns.Zone, k *store.DNSSECKey) bool {
	z := signedZone(zone)
	return z != nil && slices.ContainsFunc(z.Keys(), func(p dnssec.PublicKey) bool { return string(p.AppendData(nil)) == string(k.PublicKey) })
}

// notice takes note of answers without the key that is, or is to be, the one of the zone: the resolvers have to
// forget them before they get its DS. served is nil when the Signer leaves to the store what they are made from.
func (s *Signer) notice(z *store.ZoneToSign, served *dns.Zone) {
	if served == nil {
		served = z.Signed
	}
	if served == nil {
		served = z.Zone
	}
	if served == nil || len(z.DNSSEC.Keys) == 0 || isWithheld(served) || signsWith(served, &z.DNSSEC.Keys[0]) {
		return
	}
	ttl := uint32(0)
	for i := range served.NumSets() {
		ttl = max(ttl, served.Set(i).TTL)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uncovered[z.Key] = max(s.uncovered[z.Key], duration(ttl))
}

// waited returns for how long this server has waited for something, which is zero when it does not know of it.
func (s *Signer) waited(zone store.Key, id string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waits[waitKey{zone, id}].elapsed
}

// loadWaits reads what was counted before the server stopped.
func (s *Signer) loadWaits(ctx context.Context) error {
	waits, err := s.store.Waits(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range waits {
		s.waits[waitKey{w.Zone, w.ID}] = wait{elapsed: w.Elapsed, total: w.Total}
	}
	s.counted = s.tuning.running()
	return nil
}

// tend counts the time that passed, and takes the steps of DNSSEC that nobody has to ask for: the end of a
// change of key or of DNSSEC, and the end of the keys that are of no use.
func (s *Signer) tend(ctx context.Context) {
	zones := s.store.SecureZones()
	if changed, going := s.count(zones); changed || going && s.tuning.running()-s.saved >= saveWaits {
		s.save(ctx)
	}
	for i := range zones {
		z := &zones[i]
		if s.ended(z) {
			s.finish(ctx, z)
			continue
		}
		// A spare key that has signed for long enough.
		for j := range z.DNSSEC.Keys {
			if k := &z.DNSSEC.Keys[j]; k.Role == store.KeySpare && z.NotSigned == nil && signsWith(z.Served, k) && !s.spareSigns(z.Key, &z.DNSSEC, k) {
				s.resign(ctx, z.Key)
				break
			}
		}
	}
}

// count counts the time since the last call. It reports whether what is in the database is wrong now, because there
// is a new wait, or one that begins again, and whether some wait is still going on.
func (s *Signer) count(zones []store.SecureZone) (changed, going bool) {
	now := s.tuning.running()
	s.mu.Lock()
	defer s.mu.Unlock()
	passed := now - s.counted
	s.counted = now
	next := map[waitKey]wait{}
	for i := range zones {
		z := &zones[i]
		for id, w := range waitsOf(z) {
			k := waitKey{z.Key, id}
			old, known := s.waits[k]
			w.total = max(w.total, old.total)
			w.elapsed = old.elapsed
			if old.counting {
				w.elapsed += passed
			}
			if ttl, again := s.uncovered[z.Key]; again && waitsForZone(&z.DNSSEC) && id == keyWait(&z.DNSSEC.Keys[0]) {
				w.elapsed, w.total = 0, max(w.total, ttl)
				changed = true
			}
			changed = changed || !known
			going = going || old.counting && old.elapsed < w.total
			next[k] = w
		}
	}
	clear(s.uncovered)
	changed = changed || len(next) != len(s.waits)
	s.waits = next
	return changed, going
}

// save keeps in the database what was counted.
func (s *Signer) save(ctx context.Context) {
	s.mu.Lock()
	waits := make([]store.Wait, 0, len(s.waits))
	for k, w := range s.waits {
		waits = append(waits, store.Wait{Zone: k.zone, ID: k.id, Elapsed: w.elapsed, Total: w.total})
	}
	s.mu.Unlock()
	s.saved = s.tuning.running()
	if len(waits) == 0 && s.empty {
		return
	}
	err := s.store.SaveWaits(ctx, waits)
	if ctx.Err() != nil {
		return
	}
	s.empty = err == nil && len(waits) == 0
	s.fail(store.Key{}, "cannot keep in the database for how long the steps of DNSSEC have waited, and a restart would begin them again", err)
}

// fail writes an error of a zone, or of none, in the log, unless it is the same one as the last time. Nil is for
// when there is none any more.
func (s *Signer) fail(zone store.Key, text string, err error) {
	k := waitKey{zone, text}
	if err == nil {
		delete(s.failed, k)
		return
	}
	if s.failed[k] == err.Error() {
		return
	}
	s.failed[k] = err.Error()
	fields := []log.Field{log.Err(err)}
	if zone.Kind != "" {
		fields = []log.Field{log.String("zone", zone.Zone.String()), log.Err(err)}
	}
	s.log.Log(log.TypeService, log.LevelError, text, fields...)
}

// spareSigns reports whether a spare key still has to sign. While the zone waits for its first DS, one of any of
// its keys may be on the way to the registrar.
func (s *Signer) spareSigns(zone store.Key, d *store.DNSSEC, k *store.DNSSECKey) bool {
	return d.State == store.DNSSECAwaitingDS || s.waited(zone, spareWait(k)) < spareSigns
}

// left returns for how long a step of the administrator still has to wait, and whether the time is passing.
func (s *Signer) left(z *store.SecureZone) (left time.Duration, counting bool) {
	if waitsForZone(&z.DNSSEC) {
		k := &z.DNSSEC.Keys[0]
		w := waitsOf(z)[keyWait(k)]
		s.mu.Lock()
		known := s.waits[waitKey{z.Key, keyWait(k)}]
		ttl, again := s.uncovered[z.Key]
		s.mu.Unlock()
		total, elapsed := max(w.total, known.total, ttl), known.elapsed
		if again {
			elapsed = 0
		}
		if s.group != nil {
			elapsed = min(elapsed, s.group.Served(z.Key, k.ID))
		}
		return max(0, total-elapsed), w.counting
	}
	if z.DNSSEC.Step == store.StepWaitDS {
		return max(0, s.leftOfDS(z)), true
	}
	return 0, true
}

// leftOfDS returns for how long the DS of the keys that go away may still count for a resolver or, below zero, since
// when none does.
func (s *Signer) leftOfDS(z *store.SecureZone) time.Duration {
	left := time.Duration(math.MinInt64)
	waits := waitsOf(z)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range removedKeys(&z.DNSSEC) {
		known := s.waits[waitKey{z.Key, dsWait(k)}]
		left = max(left, max(waits[dsWait(k)].total, known.total)-known.elapsed)
	}
	return left
}

// removedKeys returns the keys that FinishDNSSEC deletes because their DS was taken out.
func removedKeys(d *store.DNSSEC) (keys []*store.DNSSECKey) {
	for i := range d.Keys {
		if k := &d.Keys[i]; k.DS.State == store.DSRemoved && (i > 0 || d.State == store.DNSSECDisabling) {
			keys = append(keys, k)
		}
	}
	return keys
}

// ended reports whether store.FinishDNSSEC may run: it deletes keys, and nothing brings them back. So what it needs
// is checked again each time, and not only the wait: that the answers are signed with the key that stays, and that
// this server knows all that the others did while it waited, such as the confirmation of the DS of a key
// that seems to be of no use.
func (s *Signer) ended(z *store.SecureZone) bool {
	d := &z.DNSSEC
	if !d.Allows(store.FinishDNSSEC) {
		return false
	}
	since := time.Duration(math.MaxInt64) // since the last wait ended
	if d.Step == store.StepWaitDS {
		since = -s.leftOfDS(z)
		if d.State != store.DNSSECDisabling && !signsWith(z.Served, &d.Keys[0]) {
			return false
		}
	} else {
		for i := range d.Keys[1:] {
			since = min(since, s.waited(z.Key, spareWait(&d.Keys[i+1]))-spareKept)
		}
	}
	return since >= 0 && (s.group == nil || s.group.Received(since))
}

// finish takes the step that nobody has to ask for.
func (s *Signer) finish(ctx context.Context, z *store.SecureZone) {
	d := &z.DNSSEC
	_, err := s.store.ChangeDNSSEC(ctx, store.DNSSECChange{Source: store.SourceServer, Zone: z.Key, Base: d.Version, Action: store.FinishDNSSEC})
	var conflict *store.ConflictError
	if errors.As(err, &conflict) || errors.Is(err, store.ErrNotFound) || ctx.Err() != nil {
		return // something changed a moment ago: the next call sees it
	}
	s.fail(z.Key, "cannot end a step of DNSSEC", err)
	if err != nil {
		return
	}
	text := "the DNSSEC keys that were of no use were deleted"
	switch d.State {
	case store.DNSSECDisabling:
		text = "DNSSEC of a zone ended"
	case store.DNSSECRolling:
		text = "the change of a DNSSEC key ended"
	}
	s.log.Log(log.TypeService, log.LevelInfo, text, log.String("zone", z.Key.Zone.String()))
}

// resign signs a zone again. When it cannot be, Store.NotSigned has the reason, and report tells it.
func (s *Signer) resign(ctx context.Context, zone store.Key) {
	if _, err := s.store.Resign(ctx, zone); ctx.Err() == nil {
		s.fail(zone, "cannot sign a zone again", err)
	}
}
