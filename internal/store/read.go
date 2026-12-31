package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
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
	// PrivateMissing means that the item has a private part that has not arrived here yet: see
	// Store.Private. An item whose private part did not arrive authenticates nobody and signs nothing.
	PrivateMissing bool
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
	if k.Kind == KindRRset || k.Kind == KindGroupRRset {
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

// Private returns the private part of an item, or nil if it has none. The error is ErrNotFound if
// there is no such item, and ErrPrivateMissing if the item has a private part that has not arrived
// yet, because its batch came through a server that had a newer version of the item already. This
// lasts until that version comes, or the same batch from a server that has it whole: for good, if no
// server has it any more. See MissingPrivate.
func (s *Store) Private(ctx context.Context, k Key) (private Private, err error) {
	if _, err := k.check(); err != nil {
		return nil, err
	}
	k = k.normalized()
	err = s.view(ctx, func(t *txn) error {
		a := s.newApplier(t, Version{})
		_, ownersExist, err := a.ownersOf(k)
		if err != nil {
			return err
		}
		if ownersExist && k.View != "" && kinds[k.Kind].zone {
			if ownersExist, err = a.viewActive(k.zoneKey()); err != nil {
				return err
			}
		}
		r, err := a.load(k)
		if err != nil {
			return err
		}
		if !ownersExist || !r.exists(k) {
			return fmt.Errorf("%s: %w", k, ErrNotFound)
		}
		if r.missing {
			return fmt.Errorf("%s: %w", k, ErrPrivateMissing)
		}
		if r.private != nil {
			private, err = s.txnKeys(t).open(k.privateRef(), r.private)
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

// rowLimit returns what LIMIT takes for a limit of this package, where zero means all the rows.
func rowLimit(limit int) int {
	if limit <= 0 {
		return -1
	}
	return limit
}

const (
	defaultZoneAlive = "(i.view = '' OR EXISTS (SELECT 1 FROM item AS d WHERE d.kind = 'zone' AND d.zone = i.zone AND d.view = '' " +
		"AND d.account = '' AND d.id = '' AND d.created <> zeroblob(16) AND i.created >= d.floor))"
	zoneExists = "EXISTS (SELECT 1 FROM item AS o WHERE o.kind = 'zone' AND o.zone = i.zone AND o.view = i.view " +
		"AND o.account = '' AND o.id = '' AND o.created <> zeroblob(16) " +
		"AND (o.view = '' OR EXISTS (SELECT 1 FROM item AS d WHERE d.kind = 'zone' AND d.zone = o.zone AND d.view = '' " +
		"AND d.account = '' AND d.id = '' AND d.created <> zeroblob(16) AND o.created >= d.floor)))"
	accountExists = "EXISTS (SELECT 1 FROM item AS o WHERE o.kind = 'account' AND o.zone = x'' AND o.view = '' " +
		"AND o.account = i.account AND o.id = '' AND o.created <> zeroblob(16))"
	groupExists = "EXISTS (SELECT 1 FROM item AS o WHERE o.kind = 'record-group' AND o.zone = x'' AND o.view = '' " +
		"AND o.account = '' AND o.id = i.id AND o.created <> zeroblob(16))"
)

// activeZoneState returns the newest version and raw JSON value of zone (for default view)
// if it exists and, for a named view, its default zone exists and the view was not created
// before the default zone's floor.
func activeZoneState(t *txn, zone Key) (newest Version, value []byte, exists bool, err error) {
	if zone.Kind != KindZone {
		return Version{}, nil, false, nil
	}
	name := nameKey(zone.Zone)
	if zone.View == "" {
		exists, err = t.get("SELECT newest, value FROM item WHERE kind = 'zone' AND zone = ? AND view = '' AND account = '' AND id = '' "+
			"AND created <> zeroblob(16)", []any{name}, &newest, &value)
		return newest, value, exists, err
	}
	exists, err = t.get("SELECT v.newest FROM item AS v JOIN item AS d "+
		"ON d.kind = 'zone' AND d.zone = v.zone AND d.view = '' AND d.account = '' AND d.id = '' "+
		"WHERE v.kind = 'zone' AND v.zone = ? AND v.view = ? AND v.account = '' AND v.id = '' "+
		"AND v.created <> zeroblob(16) AND d.created <> zeroblob(16) AND v.created >= d.floor",
		[]any{name, zone.View}, &newest)
	return newest, nil, exists, err
}

// legacyZoneRRsetMeta parses legacy ZoneData.RRsetMeta from a raw KindZone value only when
// the JSON contains "rrset_meta" (fast-path nil for native post-0008 zones).
func legacyZoneRRsetMeta(zoneVal []byte) map[string]RRsetMeta {
	if len(zoneVal) == 0 || !bytes.Contains(zoneVal, []byte(`"rrset_meta"`)) {
		return nil
	}
	return ParseZoneData(zoneVal).RRsetMeta
}

// applyLegacyRRsetMeta falls back to legacy ZoneData.RRsetMeta when a default-view RRset row
// has no native meta column value (empty string; "{}" means explicitly cleared on this version).
func applyLegacyRRsetMeta(v *Value, key Key, rawMeta string, legacy map[string]RRsetMeta) {
	if rawMeta != "" || len(legacy) == 0 || key.View != "" {
		return
	}
	if m, ok := legacy[RRsetMetaKey(key.Name, key.Type)]; ok && !m.IsZero() {
		cp := cloneRRsetMeta(m)
		v.Meta = &cp
	}
}

func (s *Store) listItems(t *txn, q Query) ([]Item, error) {
	if q.Kind == KindRRset {
		return s.listRRsets(t, q)
	}
	if q.Kind == KindGroupRRset {
		return s.listGroupRRsets(t, q)
	}
	fields := kinds[q.Kind]
	var where condition
	where.and("i.kind = ?", string(q.Kind))
	if fields.owner {
		where.and("i.created <> zeroblob(16)")
		if q.Kind == KindZone {
			where.and(defaultZoneAlive)
		}
	} else {
		where.and("i.value IS NOT NULL")
		if fields.zone {
			if fields.optionalZone {
				where.and("(i.zone = x'' OR " + zoneExists + ")")
			} else {
				where.and(zoneExists)
			}
		}
		if fields.account {
			where.and(accountExists)
		}
		if fields.group {
			where.and(groupExists)
		}
	}
	if q.Zone != nil && fields.zone {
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
	query := where.limited("SELECT i.zone, i.view, i.account, i.id, i.version, i.value, i.newest, i.private_missing FROM item AS i",
		"i.zone, i.view, i.account, i.id", q.Limit)
	var items []Item
	err := t.each(query, where.args, func(scan func(...any) error) error {
		item := Item{Key: Key{Kind: q.Kind}, Active: true}
		k := &item.Key
		var value []byte
		if err := scan(nameColumn{&k.Zone}, &k.View, &k.Account, &k.ID, &item.Version, &value, &item.Newest, &item.PrivateMissing); err != nil {
			return dbError("read an item", err)
		}
		if kinds[k.Kind].group {
			k.Zone = dns.Name{}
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

func (s *Store) listGroupRRsets(t *txn, q Query) ([]Item, error) {
	var where condition
	where.and("g.value IS NOT NULL")
	where.and("EXISTS (SELECT 1 FROM item AS o WHERE o.kind = 'record-group' AND o.zone = x'' AND o.view = '' AND o.account = '' AND o.id = g.id AND o.created <> zeroblob(16))")
	if q.ID != "" {
		where.and("g.id = ?", q.ID)
	}
	if q.Name != nil {
		where.and("g.name = ?", nameKey(*q.Name))
	}
	if q.Type != 0 {
		where.and("g.type = "+typeParam, int64(q.Type))
	}
	if q.After != nil {
		where.and("(g.id, g.name, g.type) > (?, ?, ?)", q.After.groupRRsetArgs()...)
	}
	query := where.limited("SELECT g.id, g.name, g.type, g.version, g.value, g.active FROM group_rrset AS g",
		"g.id, g.name, g.type", q.Limit)
	var items []Item
	err := t.each(query, where.args, func(scan func(...any) error) error {
		item := Item{Key: Key{Kind: KindGroupRRset}}
		var value []byte
		if err := scan(&item.Key.ID, nameColumn{&item.Key.Name}, &item.Key.Type, &item.Version, &value, &item.Active); err != nil {
			return dbError("read a group rrset", err)
		}
		item.Value = Value{Data: value}
		items = append(items, item)
		return nil
	})
	return items, err
}

// typeParam stands for the type of a set in a query that runs many times in a transaction. SQLite plans a query again each
// time that an integer given directly goes from 0 or 1, as the type A is, to another one, or back. That takes far
// longer than running it.
const typeParam = "CAST(? AS INTEGER)"

// eachRRset calls f for each set of records that the query asks for.
func (s *Store) eachRRset(t *txn, q Query, f func(Item)) error {
	zone := nameKey(*q.Zone)
	newest, zoneVal, found, err := activeZoneState(t, Key{Kind: KindZone, Zone: *q.Zone, View: q.View})
	if err != nil || !found {
		return err
	}
	legacyMeta := legacyZoneRRsetMeta(zoneVal)
	var where condition
	where.and("zone = ? AND view = ? AND value IS NOT NULL", zone, q.View)
	if q.Name != nil {
		where.and("name = ?", nameKey(*q.Name))
	}
	if q.Type != 0 {
		where.and("type = "+typeParam, int64(q.Type))
	}
	if q.After != nil {
		where.and("(name, type) > (?, ?)", q.After.rrsetArgs()[2:]...)
	}
	selectCols := "SELECT name, type, version, value, meta, active FROM rrset"
	if !s.hasRRsetMeta {
		selectCols = "SELECT name, type, version, value, '', active FROM rrset"
	}
	query := where.limited(selectCols, "name, type", q.Limit)
	return t.each(query, where.args, func(scan func(...any) error) error {
		item := Item{Key: Key{Kind: KindRRset, Zone: q.Zone.Lower(), View: q.View}}
		var value []byte
		var metaStr string
		if err := scan(nameColumn{&item.Key.Name}, &item.Key.Type, &item.Version, &value, &metaStr, &item.Active); err != nil {
			return dbError("read a set of records", err)
		}
		if item.Value, err = s.decodeWithMeta(item.Key, value, metaStr); err != nil {
			return err
		}
		applyLegacyRRsetMeta(&item.Value, item.Key, metaStr, legacyMeta)
		if item.Key.Type == dns.TypeSOA {
			serial := newest.Serial()
			if q.View == "" {
				ls, ok, lerr := loadLocalSerial(t, q.Zone.Lower())
				if lerr != nil {
					return lerr
				}
				if ok && dns.SerialGreater(ls, serial) {
					serial = ls
				}
			}
			item.Value = s.withSerial(item.Key, item.Value, serial)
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
	// ID, when non-empty, filters changes by item ID (such as a Record Group name).
	ID string
	// Name and Type, when not zero, list only the changes of these sets of records.
	Name *dns.Name
	Type dns.Type
	// Before, when not zero, lists only the batches older than it: the version of the last batch
	// already received.
	Before Version
	// Limit is the largest number of batches; zero means all of them.
	Limit int
	// Size, when not zero, ends the list with the batch whose changes take it past so many bytes, about as many as
	// they have in memory: there may be more after it, and only an empty list is the end.
	Size int
	// AllowedView, when non-nil, restricts returned changes to views for which AllowedView(view)
	// returns true ("" for the default view, non-empty for named views). When View is empty and
	// AllowedView is set, all views of Zone are scanned and filtered; batches with zero remaining
	// visible changes are omitted completely while continuing pagination until Limit is satisfied
	// or history is exhausted (specs/022 §1.B, D-0070).
	AllowedView func(view string) bool
}

// HistoryBatch is a batch in the history, with only the changes that the query asks for.
type HistoryBatch struct {
	BatchInfo
	Changes []HistoryChange
}

// HistoryChange is a change in the history. It never has the private part.
type HistoryChange struct {
	Change
	// Overridden: the change lost to one made in a server that did not know of it yet. It is a newer
	// one of the same item, or the deletion, or new creation, of the zone or the account that it was
	// made on. Nothing says whether who deleted a zone knew of its TSIG keys and permissions, nor who
	// deleted an account of what belongs to it: these are only marked for other reasons.
	Overridden bool
}

// History lists the batches kept, from the newest to the oldest.
func (s *Store) History(ctx context.Context, q HistoryQuery) (batches []HistoryBatch, err error) {
	if len(q.Kinds) == 0 {
		return nil, ErrKind
	}
	if q.AllowedView != nil && q.View != "" && !q.AllowedView(q.View) {
		return nil, nil
	}
	var where condition
	groupIndex := q.ID != "" && s.hasRecordGroups && !slices.ContainsFunc(q.Kinds, func(k Kind) bool {
		return k != KindRecordGroup && k != KindGroupRRset
	})
	allZoneViews := !groupIndex && q.AllowedView != nil && q.View == ""
	if groupIndex {
		where.and("id = ?", q.ID)
		// Match the exact WHERE clause of partial index change_by_group statically so SQLite can use it.
		where.and("kind IN ('record-group', 'group-rrset')")
		hasRG := slices.Contains(q.Kinds, KindRecordGroup)
		hasGRR := slices.Contains(q.Kinds, KindGroupRRset)
		if hasRG && !hasGRR {
			where.and("kind = 'record-group'")
		} else if !hasRG && hasGRR {
			where.and("kind = 'group-rrset'")
		}
	} else {
		if allZoneViews {
			where.and("zone = ?", nameKey(q.Zone))
		} else {
			where.and("zone = ? AND view = ?", nameKey(q.Zone), q.View)
		}
		if q.ID != "" {
			where.and("id = ?", q.ID)
		}
		args := make([]any, len(q.Kinds))
		for i, kind := range q.Kinds {
			args[i] = string(kind)
		}
		where.and("kind IN (?"+strings.Repeat(", ?", len(q.Kinds)-1)+")", args...)
	}
	if q.Name != nil {
		where.and("name = ?", nameKey(*q.Name))
	}
	if q.Type != 0 {
		where.and("type = "+typeParam, int64(q.Type))
	}
	// The changes of each batch have the same conditions, less the ones that follow.
	filter, filterArgs := where.text.String(), slices.Clone(where.args)
	selection := "SELECT DISTINCT version FROM change"
	if q.Name != nil && !groupIndex && !allZoneViews {
		// SQLite would go through the whole history of the zone to have it in order.
		selection += " INDEXED BY change_by_item"
	} else if groupIndex {
		selection += " INDEXED BY change_by_group"
	}

	if q.AllowedView != nil {
		scanLimit := 64
		if q.Limit > 32 {
			scanLimit = min(q.Limit*2, 256)
		}
		err = s.view(ctx, func(t *txn) error {
			o := overriding{t: t, voids: map[Key][]voiding{}}
			cursor := q.Before
			size := 0
			for {
				var pageWhere condition
				pageWhere.and(filter, filterArgs...)
				if !cursor.IsZero() {
					pageWhere.and("version < ?", cursor.bytes())
				}
				pageQuery := pageWhere.limited(selection, "version DESC", scanLimit)
				var versions []Version
				if err := t.each(pageQuery, pageWhere.args, func(scan func(...any) error) error {
					var v Version
					err := scan(&v)
					versions = append(versions, v)
					return err
				}); err != nil {
					return err
				}
				if len(versions) == 0 {
					return nil
				}
				for _, ver := range versions {
					if (q.Limit > 0 && len(batches) >= q.Limit) || (q.Size > 0 && size > q.Size) {
						return nil
					}
					cursor = ver
					changes, err := s.readChanges(t, ver, filter, filterArgs)
					if err != nil {
						return err
					}
					var visible []Change
					for _, c := range changes {
						if q.AllowedView(c.Key.View) {
							visible = append(visible, c)
						}
					}
					if len(visible) == 0 {
						continue
					}
					info, err := readInfo(t, ver)
					if err != nil {
						return err
					}
					b := HistoryBatch{
						BatchInfo: info,
						Changes:   make([]HistoryChange, 0, len(visible)),
					}
					for _, c := range visible {
						overridden, err := o.overridden(ver, c)
						if err != nil {
							return err
						}
						b.Changes = append(b.Changes, HistoryChange{Change: c, Overridden: overridden})
						size += changeFixedSize + c.Key.Name.Len() + c.Value.size() + c.Previous.size()
					}
					batches = append(batches, b)
				}
				if len(versions) < scanLimit || (q.Limit > 0 && len(batches) >= q.Limit) || (q.Size > 0 && size > q.Size) {
					return nil
				}
			}
		})
		if err != nil {
			return nil, err
		}
		return batches, nil
	}

	if !q.Before.IsZero() {
		where.and("version < ?", q.Before.bytes())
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
		o := overriding{t: t, voids: map[Key][]voiding{}}
		size := 0
		for i := range batches {
			if q.Size > 0 && size > q.Size {
				batches = batches[:i]
				break
			}
			b := &batches[i]
			if b.BatchInfo, err = readInfo(t, b.Version); err != nil {
				return err
			}
			changes, err := s.readChanges(t, b.Version, filter, filterArgs)
			if err != nil {
				return err
			}
			for _, c := range changes {
				overridden, err := o.overridden(b.Version, c)
				if err != nil {
					return err
				}
				b.Changes = append(b.Changes, HistoryChange{Change: c, Overridden: overridden})
				size += changeFixedSize + c.Key.Name.Len() + c.Value.size() + c.Previous.size()
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return batches, nil
}

// voiding is the deletion, or the new creation, of a zone or an account.
type voiding struct {
	version Version
	knew    Version // see Change.knew
	seen    Version // see Change.Seen
}

// overriding answers for HistoryChange.Overridden. Every server that has the same batches comes to
// the same answers.
type overriding struct {
	t     *txn
	voids map[Key][]voiding // of each zone, account, and record group, once read
}

func (o *overriding) voidsOf(owner Key) ([]voiding, error) {
	if out, ok := o.voids[owner]; ok {
		return out, nil
	}
	var out []voiding
	err := o.t.each("SELECT version, op, previous_version, zone_created, account_created, group_created, seen"+fromChange+
		" AND op IN ('delete', 'recreate')", owner.changeArgs(),
		func(scan func(...any) error) error {
			var c Change
			var v voiding
			err := scan(&v.version, &c.Op, &c.PreviousVersion, &c.Created.Zone, &c.Created.Account, &c.Created.Group, &v.seen)
			v.knew = c.knew()
			out = append(out, v)
			return err
		})
	if err != nil {
		return nil, err
	}
	// The batch of the last one may no longer be in the history.
	var floor Version
	if _, err := o.t.get("SELECT floor FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
		owner.itemArgs(), &floor); err != nil {
		return nil, err
	}
	if !floor.IsZero() {
		out = append(out, voiding{version: floor, knew: floor})
	}
	o.voids[owner] = out
	return out, nil
}

// ofOwners returns the deletions and new creations of what an item belongs to, or is.
// For items in a named view, it also includes the default zone's voids so that deleting
// or recreating the default zone is reflected in HistoryChange.Overridden.
func (o *overriding) ofOwners(k Key) (zone, account, group []voiding, err error) {
	if k.hasZoneOwner() {
		if zone, err = o.voidsOf(k.zoneKey()); err != nil {
			return nil, nil, nil, err
		}
		if k.View != "" {
			defVoids, err := o.voidsOf(ZoneKey(k.Zone))
			if err != nil {
				return nil, nil, nil, err
			}
			if len(defVoids) > 0 {
				zone = slices.Concat(zone, defVoids)
			}
		}
	}
	if kinds[k.Kind].account {
		if account, err = o.voidsOf(k.accountKey()); err != nil {
			return nil, nil, nil, err
		}
	}
	if kinds[k.Kind].group {
		group, err = o.voidsOf(k.groupKey())
	}
	return zone, account, group, err
}

// late reports whether a change was made under a creation that was already void, so that it never
// had an effect, and blind whether who voided the creation did not know of it, or of the change.
// content says that the change is one of the content of the zone or group, the only ones that voiding.seen counts.
func late(version, created Version, voids []voiding, content bool) (late, blind bool) {
	for _, v := range voids {
		if created.Less(v.version) {
			late = late || v.version.Less(version)
			blind = blind || v.knew.Less(created) || content && !v.seen.IsZero() && v.seen.Less(version)
		}
	}
	return late, blind
}

func (o *overriding) overridden(version Version, c Change) (bool, error) {
	zone, account, group, err := o.ofOwners(c.Key)
	if err != nil {
		return false, err
	}
	content := kinds[c.Key.Kind].content || kinds[c.Key.Kind].groupContent
	// A deletion of a zone, account, or record group has an effect whatever the creation it was made under.
	always := func(op Op) bool { return op == OpDelete && kinds[c.Key.Kind].owner }
	if !always(c.Op) {
		zoneLate, zoneBlind := late(version, c.Created.Zone, zone, content)
		accountLate, accountBlind := late(version, c.Created.Account, account, content)
		groupLate, groupBlind := late(version, c.Created.Group, group, content)
		if zoneLate || zoneBlind || accountLate || accountBlind || groupLate || groupBlind {
			return true, nil
		}
	}
	// Whoever made the next change of the same item that had an effect knew, or not, of this one.
	var known Version
	found := false
	err = o.t.each("SELECT version, previous_version, zone_created, account_created, group_created, op FROM change WHERE zone = ? AND view = ? "+
		"AND name = ? AND type = "+typeParam+" AND kind = ? AND account = ? AND id = ? AND version > ? ORDER BY version",
		append(c.Key.changeArgs(), version.bytes()), func(scan func(...any) error) error {
			var next Version
			var on Creations
			var op Op
			if err := scan(&next, &known, &on.Zone, &on.Account, &on.Group, &op); err != nil {
				return err
			}
			zoneLate, _ := late(next, on.Zone, zone, content)
			accountLate, _ := late(next, on.Account, account, content)
			groupLate, _ := late(next, on.Group, group, content)
			if (zoneLate || accountLate || groupLate) && !always(op) {
				return nil
			}
			found = true
			return errStop
		})
	if err != nil && !errors.Is(err, errStop) {
		return false, err
	}
	return found && known.Less(version), nil
}

// privateAt returns the private part that a version of an item has here, encrypted, or nil if it
// is not here.
func (a *applier) privateAt(k Key, version Version) (private []byte, err error) {
	r, err := a.load(k)
	if err != nil || r.version == version {
		return r.private, err
	}
	if empty, err := a.reserveEmpty(); err != nil || empty {
		return nil, err
	}
	_, err = a.t.get("SELECT private"+fromReserve+" AND version = ?8", append(k.changeArgs(), version.bytes()), &private)
	return private, err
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
	var cols string
	switch {
	case s.hasRecordGroups:
		cols = "op, kind, zone, view, name, type, account, id, value, meta, previous, previous_meta, previous_version, zone_created, account_created, group_created, private, seen"
	case s.hasRRsetMeta:
		cols = "op, kind, zone, view, name, type, account, id, value, meta, previous, previous_meta, previous_version, zone_created, account_created, zeroblob(16), private, seen"
	default:
		cols = "op, kind, zone, view, name, type, account, id, value, '', previous, '', previous_version, zone_created, account_created, zeroblob(16), private, seen"
	}
	err := t.each("SELECT "+cols+" FROM change WHERE "+filter+" AND version = ? ORDER BY position", append(args[:len(args):len(args)], version.bytes()),
		func(scan func(...any) error) error {
			var c Change
			k := &c.Key
			var value, previous []byte
			var metaStr, prevMetaStr string
			err := scan(&c.Op, &k.Kind, nameColumn{&k.Zone}, &k.View, nameColumn{&k.Name}, &k.Type, &k.Account, &k.ID,
				&value, &metaStr, &previous, &prevMetaStr, &c.PreviousVersion, &c.Created.Zone, &c.Created.Account, &c.Created.Group, &c.PrivateOmitted, &c.Seen)
			if err != nil {
				return dbError("read a change", err)
			}
			if kinds[k.Kind].group {
				k.Zone = dns.Name{}
				if k.Kind == KindRecordGroup {
					k.Name = dns.Name{}
				}
			}
			if c.Value, err = s.decodeWithMeta(*k, value, metaStr); err != nil {
				return err
			}
			c.Previous, err = s.decodeWithMeta(*k, previous, prevMetaStr)
			changes = append(changes, c)
			return err
		})
	return changes, err
}

// Received returns, for each server from which there are batches, up to which number all of them
// were received, this server included: its summary (specs/008). It counts every batch that was
// recorded, also the ones that came without a private part: no batch holds back the ones after it.
// What is still missing of them is in MissingPrivate, and never in the summary.
func (s *Store) Received(ctx context.Context) (out map[ServerID]uint64, err error) {
	err = s.view(ctx, func(t *txn) error {
		out, err = received(t)
		return err
	})
	return out, err
}

func received(t *txn) (map[ServerID]uint64, error) {
	out := map[ServerID]uint64{}
	err := t.each("SELECT server, have FROM origin", nil, func(scan func(...any) error) error {
		var server ServerID
		var have uint64
		err := scan(&server, &have)
		out[server] = have
		return err
	})
	return out, err
}

// KnownBatches reports, for each batch header in batches, whether this store already knows the
// batch under the same sequence and version-monotonicity rules as ApplyBatches (originState.knows),
// using a single read-only transaction without acquiring the writing connection.
//
// An entry is false whenever Origin, Seq or Version is invalid, the batch is not yet known, or
// its version conflicts with the stored batch or neighboring batches (ErrSequence), so callers
// forward it to ApplyBatches to handle normally.
func (s *Store) KnownBatches(ctx context.Context, batches []BatchInfo) ([]bool, error) {
	if len(batches) == 0 {
		return nil, nil
	}
	known := make([]bool, len(batches))
	err := s.view(ctx, func(t *txn) error {
		origins := make(map[ServerID]originState)
		for i, b := range batches {
			if b.Origin == 0 || b.Seq == 0 || b.Seq > maxSequence ||
				b.Version.Server != b.Origin || b.Version.Time > maxVersionTime {
				continue
			}
			state, ok := origins[b.Origin]
			if !ok {
				var err error
				state, err = readOrigin(t, b.Origin)
				if err != nil {
					return err
				}
				origins[b.Origin] = state
			}
			match, err := state.knows(t, b)
			if err != nil {
				if errors.Is(err, ErrSequence) {
					continue
				}
				return err
			}
			known[i] = match
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return known, nil
}

// MissingPrivate returns the batches, received and recorded, that came without a private part that
// this server still needs, in the order of their versions: the request to send them again (specs/008).
// It is apart from Received, and nothing waits for it. Whoever has the private part gives the version
// to BatchWithPrivate; Apply then takes the batch, and each item of it that was waiting leaves the
// list. So it does when a newer version of the item comes.
//
// It returns the ones after a version, "never" for the first ones, and at most limit of them; zero
// means all of them. When there are more, ask for them too: the first ones may never be answered, if
// the only server that had their private parts is gone.
func (s *Store) MissingPrivate(ctx context.Context, after Version, limit int) (batches []Version, err error) {
	err = s.view(ctx, func(t *txn) error {
		batches, err = missingPrivate(t, after, limit)
		return err
	})
	return batches, err
}

func missingPrivate(t *txn, after Version, limit int) (batches []Version, err error) {
	err = t.each("SELECT version FROM item WHERE private_missing = 1 AND version > ?1 "+
		"UNION SELECT version FROM reserve WHERE private_missing = 1 AND version > ?1 ORDER BY version LIMIT ?2",
		[]any{after.bytes(), rowLimit(limit)}, func(scan func(...any) error) error {
			var v Version
			err := scan(&v)
			batches = append(batches, v)
			return err
		})
	return batches, err
}

// CountMissingPrivate returns how many items have a private part that has not arrived, for who
// operates the server: an administrator ends the wait by giving a new one. reserved is how many more
// wait in changes that lost to a newer one, and that a deletion could bring back: nobody can edit
// these, and they go away with the periods of retention.
func (s *Store) CountMissingPrivate(ctx context.Context) (items, reserved int, err error) {
	err = s.view(ctx, func(t *txn) error {
		items, reserved, err = countMissingPrivate(t)
		return err
	})
	return items, reserved, err
}

func countMissingPrivate(t *txn) (items, reserved int, err error) {
	_, err = t.get("SELECT (SELECT count(*) FROM item WHERE private_missing = 1), (SELECT count(*) FROM reserve WHERE private_missing = 1)",
		nil, &items, &reserved)
	return items, reserved, err
}

// BatchOriginSeq returns the origin server and per-origin sequence number of the batch with the
// given version, or ok=false if that batch is not stored locally (for example, after retention
// pruning or snapshot import without that historical batch).
func (s *Store) BatchOriginSeq(ctx context.Context, version Version) (origin ServerID, seq uint64, ok bool, err error) {
	if version.IsZero() {
		return 0, 0, false, nil
	}
	err = s.view(ctx, func(t *txn) error {
		ok, err = t.get("SELECT origin, seq FROM batch WHERE version = ?", []any{version.bytes()}, &origin, &seq)
		return err
	})
	return origin, seq, ok, err
}

// BatchWithPrivate returns the batch of a version that another server asked for, as Batches does. The
// error is ErrNotFound if this server does not have the batch, or has none of its private parts: then
// there is nothing to send, and the request is ignored.
func (s *Store) BatchWithPrivate(ctx context.Context, version Version) (batch Batch, err error) {
	err = s.view(ctx, func(t *txn) error {
		found, err := t.get("SELECT 1 FROM batch WHERE version = ?", []any{version.bytes()}, new(int))
		if err != nil {
			return err
		}
		if found {
			if batch, err = s.readBatch(s.newApplier(t, Version{}), version); err != nil {
				return err
			}
		}
		if !slices.ContainsFunc(batch.Changes, func(c Change) bool { return len(c.Private) > 0 }) {
			return fmt.Errorf("batch %s with a private part: %w", version, ErrNotFound)
		}
		return nil
	})
	if err != nil {
		return Batch{}, err
	}
	return batch, nil
}

// Batches returns the batches of a server whose numbers are above after, in order, to send to
// another server: at most limit of them; zero means all of them. If the first one is not after+1, the
// ones before it are no longer kept. The changes have their private parts, or Change.PrivateOmitted.
func (s *Store) Batches(ctx context.Context, origin ServerID, after uint64, limit int) (batches []Batch, err error) {
	err = s.view(ctx, func(t *txn) error {
		var versions []Version
		err := t.each("SELECT version FROM batch WHERE origin = ? AND seq > ? ORDER BY seq LIMIT ?",
			[]any{origin.bytes(), int64(min(after, maxSequence)), rowLimit(limit)},
			func(scan func(...any) error) error {
				var v Version
				err := scan(&v)
				versions = append(versions, v)
				return err
			})
		if err != nil {
			return err
		}
		a := s.newApplier(t, Version{})
		for _, v := range versions {
			b, err := s.readBatch(a, v)
			if err != nil {
				return err
			}
			batches = append(batches, b)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return batches, nil
}

// readBatch reads a batch that is here, with the private parts that are here.
func (s *Store) readBatch(a *applier, version Version) (b Batch, err error) {
	if b.BatchInfo, err = readInfo(a.t, version); err != nil {
		return Batch{}, err
	}
	if b.Changes, err = s.readChanges(a.t, version, "TRUE", nil); err != nil {
		return Batch{}, err
	}
	for i := range b.Changes {
		c := &b.Changes[i]
		if !c.PrivateOmitted {
			continue
		}
		private, err := a.privateAt(c.Key, version)
		if err != nil {
			return Batch{}, err
		}
		if private != nil {
			c.PrivateOmitted = false
			if c.Private, err = a.keys.open(c.Key.privateRef(), private); err != nil {
				return Batch{}, err
			}
		}
	}
	return b, nil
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
	err = s.view(ctx, func(t *txn) error {
		var past []pastSet
		value, past, err = s.zoneAt(t, zone, at, nil)
		for _, set := range past {
			set.Active = set.wins && set.Value.Rejected == nil
			sets = append(sets, set.Item)
		}
		return err
	})
	if err != nil {
		return Value{}, nil, err
	}
	return value, sets, nil
}

// pastSet is a set of a zone at some version. Its Item.Active is not filled.
type pastSet struct {
	Item
	wins bool // see the function wins
}

// zoneStateAt returns the last creation, last deletion/recreation floor (at least minFloor),
// and newest non-void value of (name, view) at version at.
func zoneStateAt(t *txn, name []byte, view string, at, minFloor Version) (data []byte, created, floor Version, err error) {
	_, err = t.get(`
		WITH past (version, op) AS (
			SELECT version, op FROM change WHERE kind = 'zone' AND zone = ?1 AND view = ?2
			UNION ALL SELECT created, 'create' FROM item WHERE kind = 'zone' AND zone = ?1 AND view = ?2
			UNION ALL SELECT floor, 'delete' FROM item WHERE kind = 'zone' AND zone = ?1 AND view = ?2
			UNION ALL SELECT dropped, 'delete' FROM dropped_rrset WHERE zone = ?1 AND view = ?2
		)
		SELECT coalesce((SELECT max(version) FROM past WHERE version <= ?3 AND op IN ('create', 'recreate')), zeroblob(16)),
			coalesce((SELECT max(version) FROM past WHERE version <= ?3 AND op IN ('delete', 'recreate')), zeroblob(16))`,
		[]any{name, view, at.bytes()}, &created, &floor)
	if err != nil {
		return nil, Version{}, Version{}, err
	}
	floor = newer(floor, minFloor)
	// The creation that a previous value was made under is not known, but it is not newer than the
	// value, nor than the one of the change that replaced it.
	_, err = t.get(`
		WITH past (version, value, zone_created) AS (
			SELECT version, value, zone_created FROM change WHERE kind = 'zone' AND zone = ?1 AND view = ?2
			UNION ALL SELECT previous_version, previous, min(previous_version, zone_created) FROM change
				WHERE kind = 'zone' AND zone = ?1 AND view = ?2
			UNION ALL SELECT version, value, zone_created FROM item WHERE kind = 'zone' AND zone = ?1 AND view = ?2
		)
		SELECT value FROM past WHERE version <= ?3 AND zone_created >= ?4 AND value IS NOT NULL ORDER BY version DESC LIMIT 1`,
		[]any{name, view, at.bytes(), floor.bytes()}, &data)
	if err != nil {
		return nil, Version{}, Version{}, err
	}
	return data, created, floor, nil
}

// zoneAt is ZoneAt, for the sets of one name only when there is one.
func (s *Store) zoneAt(t *txn, zone Key, at Version, only *dns.Name) (value Value, sets []pastSet, err error) {
	name := nameKey(zone.Zone)
	var minFloor Version
	if zone.View != "" {
		defData, defCreated, defFloor, err := zoneStateAt(t, name, "", at, Version{})
		if err != nil {
			return Value{}, nil, err
		}
		if defData == nil || defCreated.Less(defFloor) {
			return Value{}, nil, fmt.Errorf("%s: %w", zone, ErrNotFound)
		}
		minFloor = defFloor
	}
	// Of the zone: its last creation and its last deletion until then, and its newest value that
	// is not void.
	data, created, floor, err := zoneStateAt(t, name, zone.View, at, minFloor)
	if err != nil {
		return Value{}, nil, err
	}
	// A zone that exists and was never deleted may be older than the history.
	if data == nil || created.Less(floor) {
		return Value{}, nil, fmt.Errorf("%s: %w", zone, ErrNotFound)
	}
	value = Value{Data: data}
	legacyMeta := legacyZoneRRsetMeta(data)

	// The same for each set.
	args := []any{name, zone.View, at.bytes(), floor.bytes()}
	one := ""
	if only != nil {
		one = " AND name = ?5"
		args = append(args, nameKey(*only))
	}
	metaCol, prevMetaCol := "meta", "previous_meta"
	if !s.hasRRsetMeta {
		metaCol, prevMetaCol = "''", "''"
	}
	err = t.each(`
		WITH past (name, type, version, value, meta, zone_created) AS (
			SELECT name, type, version, value, `+metaCol+`, zone_created FROM rrset WHERE zone = ?1 AND view = ?2`+one+`
			UNION ALL SELECT name, type, version, value, `+metaCol+`, zone_created FROM dropped_rrset WHERE zone = ?1 AND view = ?2`+one+`
			UNION ALL SELECT name, type, version, value, `+metaCol+`, zone_created FROM change WHERE kind = 'rrset' AND zone = ?1 AND view = ?2`+one+`
			UNION ALL SELECT name, type, previous_version, previous, `+prevMetaCol+`, min(previous_version, zone_created) FROM change
				WHERE kind = 'rrset' AND zone = ?1 AND view = ?2`+one+`
		)
		SELECT name, type, max(version), value, meta FROM past WHERE version <= ?3 AND zone_created >= ?4
		GROUP BY name, type ORDER BY name, type`,
		args, func(scan func(...any) error) error {
			item := Item{Key: Key{Kind: KindRRset, Zone: zone.Zone, View: zone.View}}
			var b []byte
			var metaStr string
			if err := scan(nameColumn{&item.Key.Name}, &item.Key.Type, &item.Version, &b, &metaStr); err != nil || b == nil {
				return err
			}
			v, err := s.decodeWithMeta(item.Key, b, metaStr)
			if err != nil {
				return err
			}
			applyLegacyRRsetMeta(&v, item.Key, metaStr, legacyMeta)
			item.Value = v
			sets = append(sets, pastSet{Item: item})
			return nil
		})
	if err != nil {
		return Value{}, nil, err
	}
	for start := 0; start < len(sets); { // each name
		var states []setState
		for _, set := range sets[start:] {
			if set.Key.Name != sets[start].Key.Name {
				break
			}
			states = append(states, setState{key: set.Key, version: set.Version})
		}
		cname, others := newestOf(states)
		for i := range states {
			sets[start+i].wins = wins(states[i].key, cname, others)
		}
		start += len(states)
	}
	return value, sets, nil
}
