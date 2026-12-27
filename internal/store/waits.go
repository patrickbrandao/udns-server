package store

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Internal wait IDs in dnssec_wait for remembered served TTLs.
const (
	waitTTLZone = "ttl/zone"
	waitTTLSOA  = "ttl/soa"
)

// SecureZone is a zone that has DNSSEC keys, as it is now. Nothing of it may be changed.
type SecureZone struct {
	Key    Key
	Kind   ZoneKind
	DNSSEC DNSSEC
	// Zone has the sets of the database, and Served is what the answers are made from: see SetSigner.
	Zone, Served *dns.Zone
	// NotSigned is the one of Store.NotSigned, or nil.
	NotSigned error
}

// SecureZones returns the zones that have DNSSEC keys, of every view. It does not read the database.
func (s *Store) SecureZones() (out []SecureZone) {
	for k, c := range s.copies.Load().zones {
		if len(c.dnssec.Keys) > 0 {
			out = append(out, SecureZone{Key: k, Kind: NormalizeZoneKind(c.head.kind), DNSSEC: c.dnssec.public(), Zone: c.zone, Served: c.served, NotSigned: c.notSigned})
		}
	}
	slices.SortFunc(out, func(a, b SecureZone) int { return compareZones(a.Key, b.Key) })
	return out
}

// SecureZone returns a zone with its DNSSEC state from a single snapshot, or ErrNotFound.
// It does not read the database.
func (s *Store) SecureZone(zone Key) (SecureZone, error) {
	k := zone.normalized()
	c := s.copies.Load().zones[k]
	if c == nil {
		return SecureZone{}, fmt.Errorf("%s: %w", zone, ErrNotFound)
	}
	return SecureZone{Key: k, Kind: NormalizeZoneKind(c.head.kind), DNSSEC: c.dnssec.public(), Zone: c.zone, Served: c.served, NotSigned: c.notSigned}, nil
}

// SetClocks sets the wall clock and the monotonic clock of the store. Intended for tests that
// simulate time in both the database and the signer. Call it before edits.
func (s *Store) SetClocks(now func() time.Time, running func() time.Duration) {
	s.now = now
	s.running = running
	run := running()
	s.ttl.mu.Lock()
	defer s.ttl.mu.Unlock()
	for k, m := range s.ttl.zones {
		m.at = run
		s.ttl.zones[k] = m
	}
}

// Wait is for how long this server has waited for something, as it counts it: DNSSEC steps have to wait, and the
// clock of the system may be wrong, or change. The store only keeps it.
type Wait struct {
	Zone Key
	ID   string
	// Elapsed and Total are kept in milliseconds.
	Elapsed, Total time.Duration
}

// Waits returns what the last SaveWaits kept, excluding internal remembered-TTL entries.
func (s *Store) Waits(ctx context.Context) (out []Wait, err error) {
	err = s.view(ctx, func(t *txn) error {
		return t.each("SELECT zone, view, id, elapsed, total FROM dnssec_wait WHERE id NOT IN (?, ?)", []any{waitTTLZone, waitTTLSOA}, func(scan func(...any) error) error {
			w := Wait{Zone: Key{Kind: KindZone}}
			var elapsed, total int64
			err := scan(nameColumn{&w.Zone.Zone}, &w.Zone.View, &w.ID, &elapsed, &total)
			w.Elapsed, w.Total = time.Duration(elapsed)*time.Millisecond, time.Duration(total)*time.Millisecond
			out = append(out, w)
			return err
		})
	})
	return out, err
}

// AddWait records a single wait row if it does not already exist (for example, marking that a DS was shown).
// It makes no batch.
func (s *Store) AddWait(ctx context.Context, w Wait) error {
	return s.update(ctx, func(t *txn) error {
		_, err := t.exec("INSERT OR IGNORE INTO dnssec_wait (zone, view, id, elapsed, total) VALUES (?, ?, ?, ?, ?)",
			nameKey(w.Zone.Zone), w.Zone.View, w.ID, w.Elapsed.Milliseconds(), w.Total.Milliseconds())
		return err
	})
}

// SaveWaits keeps all of these, and nothing of what was there, together with active remembered TTLs.
// It is no edit: it makes no batch.
func (s *Store) SaveWaits(ctx context.Context, waits []Wait) error {
	return s.update(ctx, func(t *txn) error {
		ttls := s.ttlSnapshot()
		if _, err := t.exec("DELETE FROM dnssec_wait"); err != nil {
			return err
		}
		for _, w := range waits {
			if _, err := t.exec("INSERT INTO dnssec_wait (zone, view, id, elapsed, total) VALUES (?, ?, ?, ?, ?)",
				nameKey(w.Zone.Zone), w.Zone.View, w.ID, w.Elapsed.Milliseconds(), w.Total.Milliseconds()); err != nil {
				return err
			}
		}
		for _, w := range ttls {
			if _, err := t.exec("INSERT INTO dnssec_wait (zone, view, id, elapsed, total) VALUES (?, ?, ?, ?, ?)",
				nameKey(w.Zone.Zone), w.Zone.View, w.ID, w.Elapsed.Milliseconds(), w.Total.Milliseconds()); err != nil {
				return err
			}
		}
		return nil
	})
}

// LastVersion returns the newest version that this server has seen, its own or of another one, or zero. Its time is
// the one of the clock of who made it, or later.
func (s *Store) LastVersion(ctx context.Context) (last Version, err error) {
	err = s.view(ctx, func(t *txn) error {
		_, err := t.get("SELECT last FROM clock", nil, &last)
		return err
	})
	return last, err
}

// ttlMemory tracks how long resolvers may still hold older, higher-TTL records that this server
// stopped serving at monotonic instant at.
type ttlMemory struct {
	zoneLeft, soaLeft time.Duration
	at                time.Duration
}

type ttlTracker struct {
	mu    sync.Mutex
	zones map[Key]ttlMemory
}

func newTTLTracker() *ttlTracker {
	return &ttlTracker{zones: map[Key]ttlMemory{}}
}

// isWithheldZone reports whether a zone's attached state indicates SERVFAIL (nothing served to cache).
func isWithheldZone(z *dns.Zone) bool {
	if z == nil {
		return false
	}
	w, ok := z.Attached().(interface{ Withheld() bool })
	return ok && w.Withheld()
}

// servedTTLs returns the largest RRset TTL and the SOA TTL currently served by z.
func servedTTLs(z *dns.Zone) (maxTTL, soaTTL uint32) {
	if z == nil || isWithheldZone(z) {
		return 0, 0
	}
	for i := range z.NumNames() {
		for n, j := z.NameAt(i), 0; j < n.NumSets(); j++ {
			maxTTL = max(maxTTL, n.TTL(j))
		}
	}
	if soa := z.Lookup(z.Name(), dns.TypeSOA); soa.Kind == dns.Found {
		soaTTL = soa.Set.TTL
	}
	return maxTTL, soaTTL
}

// loadServedTTLs reads persisted ttl/zone and ttl/soa entries when opening the database.
func (s *Store) loadServedTTLs(t *txn) error {
	if s.ttl == nil {
		return nil
	}
	run := s.running()
	s.ttl.mu.Lock()
	defer s.ttl.mu.Unlock()
	clear(s.ttl.zones)
	return t.each("SELECT zone, view, id, elapsed, total FROM dnssec_wait WHERE id IN (?, ?)", []any{waitTTLZone, waitTTLSOA}, func(scan func(...any) error) error {
		k := Key{Kind: KindZone}
		var id string
		var elapsed, total int64
		if err := scan(nameColumn{&k.Zone}, &k.View, &id, &elapsed, &total); err != nil {
			return err
		}
		left := max(0, time.Duration(total-elapsed)*time.Millisecond)
		if left == 0 {
			return nil
		}
		k = k.normalized()
		m := s.ttl.zones[k]
		m.at = run
		if id == waitTTLZone {
			m.zoneLeft = max(m.zoneLeft, left)
		} else {
			m.soaLeft = max(m.soaLeft, left)
		}
		s.ttl.zones[k] = m
		return nil
	})
}

// observeServed updates remembered TTLs whenever the served zones of this server change.
// It counts from the monotonic instant when the answers of this server actually changed.
func (s *Store) observeServed(old, next *zoneCopies) {
	if old == nil {
		return
	}
	run := s.running()
	s.ttl.mu.Lock()
	defer s.ttl.mu.Unlock()
	for k, before := range old.zones {
		after := next.zones[k]
		if after != nil && after.served == before.served {
			continue
		}
		oldMax, oldSOA := servedTTLs(before.served)
		if oldMax == 0 && oldSOA == 0 {
			continue
		}
		var newMax, newSOA uint32
		if after != nil {
			newMax, newSOA = servedTTLs(after.served)
		}
		if oldMax <= newMax && oldSOA <= newSOA {
			continue
		}
		m := s.ttl.zones[k]
		passed := max(0, run-m.at)
		m.zoneLeft = max(0, m.zoneLeft-passed)
		m.soaLeft = max(0, m.soaLeft-passed)
		if oldMax > newMax {
			m.zoneLeft = max(m.zoneLeft, time.Duration(oldMax)*time.Second)
		}
		if oldSOA > newSOA {
			m.soaLeft = max(m.soaLeft, time.Duration(oldSOA)*time.Second)
		}
		m.at = run
		s.ttl.zones[k] = m
	}
}

// dbServedTTLs returns the largest RRset TTL and SOA TTL that a freshly loaded zoneCopy will serve.
func dbServedTTLs(c *zoneCopy) (maxTTL, soaTTL uint32) {
	if c == nil {
		return 0, 0
	}
	maxTTL, soaTTL = servedTTLs(c.zone)
	if len(c.dnssec.Keys) > 0 {
		maxTTL, soaTTL = min(maxTTL, maxSignedTTL), min(soaTTL, maxSignedTTL)
	}
	return maxTTL, soaTTL
}

// recordDroppedTTLs persists lowered or removed served TTLs inside the batch transaction so that
// a crash immediately after commit never forgets a higher TTL that was just served.
func (s *Store) recordDroppedTTLs(t *txn, next *renewal) error {
	if next == nil || !next.changed || next.current == nil {
		return nil
	}
	upsert := func(zone Key, id string, ttl uint32) error {
		ms := (time.Duration(ttl) * time.Second).Milliseconds()
		_, err := t.exec("INSERT INTO dnssec_wait (zone, view, id, elapsed, total) VALUES (?, ?, ?, 0, ?) "+
			"ON CONFLICT (zone, view, id) DO UPDATE SET total = max(total - elapsed, excluded.total), elapsed = 0",
			nameKey(zone.Zone), zone.View, id, ms)
		return err
	}
	for k, before := range next.current.zones {
		after := next.zones[k]
		if after == before {
			continue
		}
		oldMax, oldSOA := servedTTLs(before.served)
		if oldMax == 0 && oldSOA == 0 {
			continue
		}
		// Check the database zone too: if the batch will be signed apart, after.served still equals
		// before.served for now, but after a crash the new lower TTL will be in the database.
		newMax, newSOA := dbServedTTLs(after)
		if oldMax > newMax {
			if err := upsert(k, waitTTLZone, oldMax); err != nil {
				return err
			}
		}
		if oldSOA > newSOA {
			if err := upsert(k, waitTTLSOA, oldSOA); err != nil {
				return err
			}
		}
	}
	return nil
}

// RememberedTTL returns how long resolvers may still hold older sets or SOA records that this
// server stopped serving for zone, counting only running time.
func (s *Store) RememberedTTL(zone Key) (zoneLeft, soaLeft time.Duration) {
	k := zone.normalized()
	run := s.running()
	s.ttl.mu.Lock()
	defer s.ttl.mu.Unlock()
	m, ok := s.ttl.zones[k]
	if !ok {
		return 0, 0
	}
	passed := max(0, run-m.at)
	zoneLeft = max(0, m.zoneLeft-passed)
	soaLeft = max(0, m.soaLeft-passed)
	if zoneLeft == 0 && soaLeft == 0 {
		delete(s.ttl.zones, k)
	}
	return zoneLeft, soaLeft
}

// rememberedZoneTTL returns the maximum remaining remembered TTL across the default view and
// all views (including recently deleted ones) of zoneName.
func (s *Store) rememberedZoneTTL(zoneName dns.Name) (zoneLeft, soaLeft time.Duration) {
	lower := zoneName.Lower()
	run := s.running()
	s.ttl.mu.Lock()
	defer s.ttl.mu.Unlock()
	for k, m := range s.ttl.zones {
		if k.Zone != lower {
			continue
		}
		passed := max(0, run-m.at)
		zl := max(0, m.zoneLeft-passed)
		sl := max(0, m.soaLeft-passed)
		if zl == 0 && sl == 0 {
			delete(s.ttl.zones, k)
			continue
		}
		zoneLeft = max(zoneLeft, zl)
		soaLeft = max(soaLeft, sl)
	}
	return zoneLeft, soaLeft
}

// HasRememberedTTLs reports whether any zone has a remembered served TTL still decaying above
// what the zone currently serves.
func (s *Store) HasRememberedTTLs() bool {
	return len(s.ttlSnapshot()) > 0
}

// ttlSnapshot returns the remembered-TTL wait rows to keep in dnssec_wait.
func (s *Store) ttlSnapshot() (out []Wait) {
	copies := s.copies.Load()
	run := s.running()
	s.ttl.mu.Lock()
	defer s.ttl.mu.Unlock()
	for k, m := range s.ttl.zones {
		passed := max(0, run-m.at)
		zoneLeft := max(0, m.zoneLeft-passed)
		soaLeft := max(0, m.soaLeft-passed)
		if zoneLeft == 0 && soaLeft == 0 {
			delete(s.ttl.zones, k)
			continue
		}
		var servedMax, servedSOA, dbMax, dbSOA uint32
		if copies != nil {
			if c := copies.zones[k]; c != nil {
				servedMax, servedSOA = servedTTLs(c.served)
				dbMax, dbSOA = dbServedTTLs(c)
			}
		}
		// Keep in the database whenever the decaying TTL or the TTL still being served (e.g. while
		// signing apart) exceeds what the database zone guarantees on restart.
		if need := max(zoneLeft, time.Duration(servedMax)*time.Second); need > time.Duration(dbMax)*time.Second {
			out = append(out, Wait{Zone: k, ID: waitTTLZone, Total: need})
		}
		if need := max(soaLeft, time.Duration(servedSOA)*time.Second); need > time.Duration(dbSOA)*time.Second {
			out = append(out, Wait{Zone: k, ID: waitTTLSOA, Total: need})
		}
	}
	// Also preserve higher TTLs that this server is still serving while a lower-TTL edit waits
	// to be signed apart (or failed to sign), so SaveWaits on tick or clean shutdown never drops them.
	if copies != nil {
		for k, c := range copies.zones {
			if _, seen := s.ttl.zones[k]; seen || (c.notSigned == nil && (c.signed || len(c.dnssec.Keys) == 0)) {
				continue
			}
			servedMax, servedSOA := servedTTLs(c.served)
			dbMax, dbSOA := dbServedTTLs(c)
			if servedMax > dbMax {
				out = append(out, Wait{Zone: k, ID: waitTTLZone, Total: time.Duration(servedMax) * time.Second})
			}
			if servedSOA > dbSOA {
				out = append(out, Wait{Zone: k, ID: waitTTLSOA, Total: time.Duration(servedSOA) * time.Second})
			}
		}
	}
	return out
}

func ceilSeconds(d time.Duration) uint32 {
	if d <= 0 {
		return 0
	}
	s := (d + time.Second - 1) / time.Second
	if s > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(s)
}
