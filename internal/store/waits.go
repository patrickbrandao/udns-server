package store

import (
	"context"
	"encoding/binary"
	"math"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// SecureZone is a zone that has DNSSEC keys, as it is now. Nothing of it may be changed.
type SecureZone struct {
	Key    Key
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
			out = append(out, SecureZone{Key: k, DNSSEC: c.dnssec.public(), Zone: c.zone, Served: c.served, NotSigned: c.notSigned})
		}
	}
	slices.SortFunc(out, func(a, b SecureZone) int { return compareZones(a.Key, b.Key) })
	return out
}

// Wait is for how long this server has waited for something, as it counts it: DNSSEC steps have to wait, and the
// clock of the system may be wrong, or change. The store only keeps it.
type Wait struct {
	Zone Key
	ID   string
	// Elapsed and Total are kept in milliseconds.
	Elapsed, Total time.Duration
}

// Waits returns what the last SaveWaits kept.
func (s *Store) Waits(ctx context.Context) (out []Wait, err error) {
	err = s.view(ctx, func(t *txn) error {
		return t.each("SELECT zone, view, id, elapsed, total FROM dnssec_wait", nil, func(scan func(...any) error) error {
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

// SaveWaits keeps all of these, and nothing of what was there. It is no edit: it makes no batch.
func (s *Store) SaveWaits(ctx context.Context, waits []Wait) error {
	return s.update(ctx, func(t *txn) error {
		if _, err := t.exec("DELETE FROM dnssec_wait"); err != nil {
			return err
		}
		for _, w := range waits {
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

// remembered returns for how many seconds more a resolver may have a set of the zone that was changed or deleted
// before at, such as one whose TTL was lowered just before a change of key. typ is zero for the sets of any type.
func remembered(t *txn, zone Key, typ dns.Type, at time.Time) (seconds uint32, err error) {
	err = t.each("SELECT substr(change.previous, 1, 4), batch.time FROM change JOIN batch ON batch.version = change.version "+
		"WHERE change.zone = ?1 AND change.view = ?2 AND change.kind = 'rrset' AND change.previous IS NOT NULL AND ?3 IN (0, change.type) UNION ALL "+
		"SELECT substr(value, 1, 4), batch.time FROM dropped_rrset JOIN batch ON batch.version = dropped WHERE zone = ?1 AND view = ?2 AND ?3 IN (0, type)",
		[]any{nameKey(zone.Zone), zone.View, int(typ)},
		func(scan func(...any) error) error {
			var b []byte
			var changed int64
			if err := scan(&b, &changed); err != nil {
				return dbError("read the history of a zone", err)
			}
			if len(b) < 4 {
				return nil // a value that is not valid was never in an answer
			}
			ttl := int64(binary.BigEndian.Uint32(b))
			// With a clock that went back, the time that passed is not known.
			left := ttl - max(0, (at.UnixMilli()-changed)/1000)
			seconds = max(seconds, uint32(min(max(left, 0), math.MaxUint32)))
			return nil
		})
	return seconds, err
}
