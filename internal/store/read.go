package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// ErrNotFound: the item, or the zone or account asked for, does not exist.
var ErrNotFound = errors.New("not found")

// Item is an item that exists.
type Item struct {
	Key Key
	// Version is the one of the value: what EditItem.Base takes.
	Version Version
	// Value of a SOA record has the serial of the zone.
	Value Value
	// Active is false for a set of records that is not in the answers: it lost to an incompatible
	// one of the same name (D-0017), or Value.Rejected says why this server does not use it. It
	// is true for every other item.
	Active bool
	// Newest, of a zone, is the newest version among everything that changed its content, also
	// what was deleted. Its Serial is the one of the zone.
	Newest Version
}

// Query says which items to list. They come in the order of their keys: the names in the
// canonical order of DNSSEC, the other fields in the order of their bytes.
type Query struct {
	Kind Kind
	// Zone and View are required for sets of records. For the other kinds that belong to a zone,
	// a nil Zone lists the ones of every zone and view.
	Zone *dns.Name
	View string
	// Name, Type, Account and ID, when not zero, list only what has them.
	Name    *dns.Name
	Type    dns.Type
	Account string
	ID      string
	// After, when not nil, is the key of the last item already received.
	After *Key
	// Limit is the largest number of items; zero means all of them.
	Limit int
}

// query returns the query that finds only k, whose fields must be right.
func (k Key) query() Query {
	q := Query{Kind: k.Kind, Zone: &k.Zone, View: k.View, Type: k.Type, Account: k.Account, ID: k.ID}
	if k.Kind == KindRRset {
		q.Name = &k.Name
	}
	return q
}

// setsQuery returns the query that finds the sets of a zone.
func (k Key) setsQuery() Query { return Query{Kind: KindRRset, Zone: &k.Zone, View: k.View} }

// Items lists the items of one kind that exist. The zones and accounts that they belong to exist
// too: if the one asked for does not, there are none.
func (s *Store) Items(ctx context.Context, q Query) (items []Item, err error) {
	if _, known := kinds[q.Kind]; !known {
		return nil, ErrKind
	}
	if q.Kind == KindRRset && q.Zone == nil {
		return nil, ErrKeyFields
	}
	err = s.view(ctx, func(t *txn) error {
		items, err = s.listItems(t, q)
		return err
	})
	return items, err
}

// Item returns an item, or ErrNotFound.
func (s *Store) Item(ctx context.Context, k Key) (Item, error) {
	if _, err := k.check(); err != nil {
		return Item{}, err
	}
	items, err := s.Items(ctx, k.query())
	if err == nil && len(items) == 0 {
		err = fmt.Errorf("%s: %w", k, ErrNotFound)
	}
	if err != nil {
		return Item{}, err
	}
	return items[0], nil
}

// Private returns the private part of an item, nil if it has none, or ErrNotFound.
func (s *Store) Private(ctx context.Context, k Key) (private Private, err error) {
	if _, err := k.check(); err != nil {
		return nil, err
	}
	k = k.normalized()
	err = s.view(ctx, func(t *txn) error {
		a := newApplier(t, s.keys, Version{})
		_, ownersExist, err := a.ownersOf(k)
		if err != nil {
			return err
		}
		r, err := a.load(k)
		if err != nil {
			return err
		}
		if !ownersExist || !r.exists(k) {
			return fmt.Errorf("%s: %w", k, ErrNotFound)
		}
		if r.private != nil {
			private, err = s.keys.open(k.privateRef(), r.private)
		}
		return err
	})
	return private, err
}

// condition is the WHERE clause of a query being made.
type condition struct {
	text strings.Builder
	args []any
}

// and adds a term, which has no value in its text: they go in args.
func (c *condition) and(term string, args ...any) {
	if c.text.Len() > 0 {
		c.text.WriteString(" AND ")
	}
	c.text.WriteString(term)
	c.args = append(c.args, args...)
}

// limited adds the order and the limit, and returns the whole query.
func (c *condition) limited(selection, order string, limit int) string {
	c.text.WriteString(" ORDER BY " + order)
	if limit > 0 {
		c.text.WriteString(" LIMIT ?")
		c.args = append(c.args, limit)
	}
	return selection + " WHERE " + c.text.String()
}

const (
	zoneExists = "EXISTS (SELECT 1 FROM item AS o WHERE o.kind = 'zone' AND o.zone = i.zone AND o.view = i.view " +
		"AND o.account = '' AND o.id = '' AND o.created <> zeroblob(16))"
	accountExists = "EXISTS (SELECT 1 FROM item AS o WHERE o.kind = 'account' AND o.zone = x'' AND o.view = '' " +
		"AND o.account = i.account AND o.id = '' AND o.created <> zeroblob(16))"
)

func (s *Store) listItems(t *txn, q Query) ([]Item, error) {
	if q.Kind == KindRRset {
		return s.listRRsets(t, q)
	}
	fields := kinds[q.Kind]
	var where condition
	where.and("i.kind = ?", string(q.Kind))
	if fields.owner {
		where.and("i.created <> zeroblob(16)")
	} else {
		where.and("i.value IS NOT NULL")
		if fields.zone {
			where.and(zoneExists)
		}
		if fields.account {
			where.and(accountExists)
		}
	}
	if q.Zone != nil {
		where.and("i.zone = ? AND i.view = ?", nameKey(*q.Zone), q.View)
	}
	if q.Account != "" {
		where.and("i.account = ?", q.Account)
	}
	if q.ID != "" {
		where.and("i.id = ?", q.ID)
	}
	if q.After != nil {
		where.and("(i.zone, i.view, i.account, i.id) > (?, ?, ?, ?)", q.After.itemArgs()[1:]...)
	}
	query := where.limited("SELECT i.zone, i.view, i.account, i.id, i.version, i.value, i.newest FROM item AS i",
		"i.zone, i.view, i.account, i.id", q.Limit)
	var items []Item
	err := t.each(query, where.args, func(scan func(...any) error) error {
		item := Item{Key: Key{Kind: q.Kind}, Active: true}
		k := &item.Key
		var value []byte
		if err := scan(nameColumn{&k.Zone}, &k.View, &k.Account, &k.ID, &item.Version, &value, &item.Newest); err != nil {
			return dbError("read an item", err)
		}
		item.Value = Value{Data: value}
		items = append(items, item)
		return nil
	})
	return items, err
}

func (s *Store) listRRsets(t *txn, q Query) (items []Item, err error) {
	err = s.eachRRset(t, q, func(item Item) { items = append(items, item) })
	return items, err
}

// eachRRset calls f for each set of records that the query asks for.
func (s *Store) eachRRset(t *txn, q Query, f func(Item)) error {
	zone := nameKey(*q.Zone)
	var newest Version
	found, err := t.get("SELECT newest FROM item WHERE kind = 'zone' AND zone = ? AND view = ? AND account = '' AND id = '' "+
		"AND created <> zeroblob(16)", []any{zone, q.View}, &newest)
	if err != nil || !found {
		return err
	}
	var where condition
	where.and("zone = ? AND view = ? AND value IS NOT NULL", zone, q.View)
	if q.Name != nil {
		where.and("name = ?", nameKey(*q.Name))
	}
	if q.Type != 0 {
		where.and("type = ?", int64(q.Type))
	}
	if q.After != nil {
		where.and("(name, type) > (?, ?)", q.After.rrsetArgs()[2:]...)
	}
	query := where.limited("SELECT name, type, version, value, active FROM rrset", "name, type", q.Limit)
	return t.each(query, where.args, func(scan func(...any) error) error {
		item := Item{Key: Key{Kind: KindRRset, Zone: q.Zone.Lower(), View: q.View}}
		var value []byte
		if err := scan(nameColumn{&item.Key.Name}, &item.Key.Type, &item.Version, &value, &item.Active); err != nil {
			return dbError("read a set of records", err)
		}
		if item.Value, err = s.decode(item.Key, value); err != nil {
			return err
		}
		if item.Key.Type == dns.TypeSOA {
			item.Value = s.withSerial(item.Key, item.Value, newest.Serial())
		}
		item.Active = item.Active && item.Value.Rejected == nil
		f(item)
		return nil
	})
}

// HistoryQuery says which part of the history to list.
type HistoryQuery struct {
	// Kinds are the kinds of items to show, at least one. Only the changes of these kinds come,
	// so that each caller sees only what it may.
	Kinds []Kind
	// Zone and View, for the kinds that belong to a zone. For the others, leave them zero.
	Zone dns.Name
	View string
	// Name and Type, when not zero, list only the changes of these sets of records.
	Name *dns.Name
	Type dns.Type
	// Before, when not zero, lists only the batches older than it: the version of the last batch
	// already received.
	Before Version
	// Limit is the largest number of batches; zero means all of them.
	Limit int
}

// HistoryBatch is a batch in the history, with only the changes that the query asks for.
type HistoryBatch struct {
	BatchInfo
	Changes []HistoryChange
}

// HistoryChange is a change in the history. It never has the private part.
type HistoryChange struct {
	Change
	// Overridden: the change lost to a newer one, made in a server that did not know of it yet.
	Overridden bool
}

// History lists the batches kept, from the newest to the oldest.
func (s *Store) History(ctx context.Context, q HistoryQuery) (batches []HistoryBatch, err error) {
	if len(q.Kinds) == 0 {
		return nil, ErrKind
	}
	var where condition
	where.and("zone = ? AND view = ?", nameKey(q.Zone), q.View)
	if q.Name != nil {
		where.and("name = ?", nameKey(*q.Name))
	}
	if q.Type != 0 {
		where.and("type = ?", int64(q.Type))
	}
	args := make([]any, len(q.Kinds))
	for i, kind := range q.Kinds {
		args[i] = string(kind)
	}
	where.and("kind IN (?"+strings.Repeat(", ?", len(q.Kinds)-1)+")", args...)
	// The changes of each batch have the same conditions, less the ones that follow.
	filter, filterArgs := where.text.String(), where.args
	if !q.Before.IsZero() {
		where.and("version < ?", q.Before.bytes())
	}
	selection := "SELECT DISTINCT version FROM change"
	if q.Name != nil {
		// SQLite would go through the whole history of the zone to have it in order.
		selection += " INDEXED BY change_by_item"
	}
	query := where.limited(selection, "version DESC", q.Limit)

	err = s.view(ctx, func(t *txn) error {
		err := t.each(query, where.args, func(scan func(...any) error) error {
			var b HistoryBatch
			err := scan(&b.Version)
			batches = append(batches, b)
			return err
		})
		if err != nil {
			return err
		}
		for i := range batches {
			b := &batches[i]
			if b.BatchInfo, err = readInfo(t, b.Version); err != nil {
				return err
			}
			changes, err := s.readChanges(t, b.Version, filter, filterArgs)
			if err != nil {
				return err
			}
			for _, c := range changes {
				overridden, err := isOverridden(t, b.Version, c.Key)
				if err != nil {
					return err
				}
				b.Changes = append(b.Changes, HistoryChange{Change: c, Overridden: overridden})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return batches, nil
}

// isOverridden looks at the next change of the same item: whoever made it knew, or not, of this
// one. Every server that has both comes to the same answer.
func isOverridden(t *txn, version Version, k Key) (bool, error) {
	var known Version
	found, err := t.get("SELECT previous_version FROM change WHERE zone = ? AND view = ? AND name = ? AND type = ? "+
		"AND kind = ? AND account = ? AND id = ? AND version > ? ORDER BY version LIMIT 1",
		append(k.changeArgs(), version.bytes()), &known)
	return found && known.Less(version), err
}

func readInfo(t *txn, version Version) (b BatchInfo, err error) {
	var ms int64
	b.Version = version
	_, err = t.get("SELECT origin, seq, author, source, time FROM batch WHERE version = ?", []any{version.bytes()},
		&b.Origin, &b.Seq, &b.Author, &b.Source, &ms)
	b.Time = time.UnixMilli(ms).UTC()
	return b, err
}

// readChanges reads the changes of a batch that fit the filter, without the private parts.
func (s *Store) readChanges(t *txn, version Version, filter string, args []any) ([]Change, error) {
	var changes []Change
	err := t.each("SELECT op, kind, zone, view, name, type, account, id, value, previous, previous_version "+
		"FROM change WHERE "+filter+" AND version = ? ORDER BY position", append(args[:len(args):len(args)], version.bytes()),
		func(scan func(...any) error) error {
			var c Change
			k := &c.Key
			var value, previous []byte
			err := scan(&c.Op, &k.Kind, nameColumn{&k.Zone}, &k.View, nameColumn{&k.Name}, &k.Type, &k.Account, &k.ID,
				&value, &previous, &c.PreviousVersion)
			if err != nil {
				return dbError("read a change", err)
			}
			if c.Value, err = s.decode(*k, value); err != nil {
				return err
			}
			c.Previous, err = s.decode(*k, previous)
			changes = append(changes, c)
			return err
		})
	return changes, err
}

// Received returns, for each server from which there are batches, up to which number all of them
// were received, this server included: its summary (specs/008).
func (s *Store) Received(ctx context.Context) (map[ServerID]uint64, error) {
	out := map[ServerID]uint64{}
	err := s.view(ctx, func(t *txn) error {
		return t.each("SELECT server, have FROM origin", nil, func(scan func(...any) error) error {
			var server ServerID
			var have uint64
			err := scan(&server, &have)
			out[server] = have
			return err
		})
	})
	return out, err
}

// Batches returns the batches of a server whose numbers are above after, in order, to send to
// another server: at most limit of them. If the first one is not after+1, the ones before it are
// no longer kept. The changes have their private parts; see Change.Private.
func (s *Store) Batches(ctx context.Context, origin ServerID, after uint64, limit int) (batches []Batch, err error) {
	err = s.view(ctx, func(t *txn) error {
		err := t.each("SELECT version FROM batch WHERE origin = ? AND seq > ? ORDER BY seq LIMIT ?",
			[]any{origin.bytes(), int64(min(after, maxSequence)), limit},
			func(scan func(...any) error) error {
				var b Batch
				err := scan(&b.Version)
				batches = append(batches, b)
				return err
			})
		if err != nil {
			return err
		}
		a := newApplier(t, s.keys, Version{})
		for i := range batches {
			b := &batches[i]
			if b.BatchInfo, err = readInfo(t, b.Version); err != nil {
				return err
			}
			if b.Changes, err = s.readChanges(t, b.Version, "TRUE", nil); err != nil {
				return err
			}
			for j := range b.Changes {
				c := &b.Changes[j]
				if c.Key.Kind == KindRRset || c.Op == OpDelete {
					continue
				}
				r, err := a.load(c.Key)
				if err != nil {
					return err
				}
				if r.version == b.Version && r.private != nil {
					if c.Private, err = s.keys.open(c.Key.privateRef(), r.private); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return batches, nil
}

// ZoneAt returns a zone as it was at a version, which may be VersionAt of an instant: its value
// and its sets of records, also the ones that were not active, in the order of their names. The
// serial of the SOA is zero. It uses the versions of now and all the ones that the history keeps, so it is only right as far
// back as the history goes. It returns ErrNotFound if the zone did not exist.
//
// The zone returned is the one that this server would show then if it had received at once every
// batch that it has by now.
func (s *Store) ZoneAt(ctx context.Context, zone Key, at Version) (value Value, sets []Item, err error) {
	if _, err := zone.check(); err != nil || zone.Kind != KindZone {
		return Value{}, nil, errors.Join(ErrKind, err)
	}
	zone = zone.normalized()
	name := nameKey(zone.Zone)
	err = s.view(ctx, func(t *txn) error {
		// Of the zone: its newest value, its last creation and its last deletion, until then.
		var data []byte
		var created, floor Version
		_, err := t.get(`
			WITH past (version, value, op) AS (
				SELECT version, value, op FROM change WHERE kind = 'zone' AND zone = ?1 AND view = ?2
				UNION ALL SELECT previous_version, previous, 'put' FROM change WHERE kind = 'zone' AND zone = ?1 AND view = ?2
				UNION ALL SELECT version, value, 'put' FROM item WHERE kind = 'zone' AND zone = ?1 AND view = ?2
				UNION ALL SELECT created, NULL, 'create' FROM item WHERE kind = 'zone' AND zone = ?1 AND view = ?2
				UNION ALL SELECT floor, NULL, 'delete' FROM item WHERE kind = 'zone' AND zone = ?1 AND view = ?2
				UNION ALL SELECT dropped, NULL, 'delete' FROM dropped_rrset WHERE zone = ?1 AND view = ?2
			)
			SELECT (SELECT value FROM past WHERE version <= ?3 AND value IS NOT NULL ORDER BY version DESC LIMIT 1),
				coalesce((SELECT max(version) FROM past WHERE version <= ?3 AND op IN ('create', 'recreate')), zeroblob(16)),
				coalesce((SELECT max(version) FROM past WHERE version <= ?3 AND op IN ('delete', 'recreate')), zeroblob(16))`,
			[]any{name, zone.View, at.bytes()}, &data, &created, &floor)
		if err != nil {
			return err
		}
		// A zone that exists and was never deleted may be older than the history.
		if data == nil || created.Less(floor) {
			return fmt.Errorf("%s: %w", zone, ErrNotFound)
		}
		value = Value{Data: data}

		// Of each set: the newest of its versions until then, unless it was deleted or void.
		err = t.each(`
			WITH past (name, type, version, value) AS (
				SELECT name, type, version, value FROM rrset WHERE zone = ?1 AND view = ?2
				UNION ALL SELECT name, type, version, value FROM dropped_rrset WHERE zone = ?1 AND view = ?2
				UNION ALL SELECT name, type, version, value FROM change WHERE kind = 'rrset' AND zone = ?1 AND view = ?2
				UNION ALL SELECT name, type, previous_version, previous FROM change
					WHERE kind = 'rrset' AND zone = ?1 AND view = ?2
			)
			SELECT name, type, max(version), value FROM past WHERE version <= ?3 AND version >= ?4
			GROUP BY name, type ORDER BY name, type`,
			[]any{name, zone.View, at.bytes(), floor.bytes()},
			func(scan func(...any) error) error {
				item := Item{Key: Key{Kind: KindRRset, Zone: zone.Zone, View: zone.View}}
				var b []byte
				if err := scan(nameColumn{&item.Key.Name}, &item.Key.Type, &item.Version, &b); err != nil || b == nil {
					return err
				}
				v, err := s.decode(item.Key, b)
				item.Value = v
				sets = append(sets, item)
				return err
			})
		for start := 0; start < len(sets); { // each name
			var states []setState
			for _, item := range sets[start:] {
				if item.Key.Name != sets[start].Key.Name {
					break
				}
				states = append(states, setState{key: item.Key, version: item.Version})
			}
			cname, others := newestOf(states)
			for i := range states {
				item := &sets[start+i]
				item.Active = wins(item.Key, cname, others) && item.Value.Rejected == nil
			}
			start += len(states)
		}
		return err
	})
	if err != nil {
		return Value{}, nil, err
	}
	return value, sets, nil
}
