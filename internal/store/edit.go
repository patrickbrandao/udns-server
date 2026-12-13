package store

import (
	"context"
	"fmt"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Edit is a group of changes asked for in this server.
type Edit struct {
	Author string // the account, or what acted for it
	Source Source
	Items  []EditItem
}

// EditItem asks for a new value of an item, or for its deletion.
type EditItem struct {
	Key Key
	// Base is Item.Version as it was read, or zero when the item did not exist. If it is not the
	// current one, the whole edit is refused with a *ConflictError.
	Base Version
	// Value is the new value. The zero value deletes the item.
	Value Value
	// Private is the new private part. Nil keeps the one that the item has; an empty one that is
	// not nil removes it.
	Private Private
}

// ConflictError means that an edit was refused, and nothing of it written, because items changed
// after they were read.
type ConflictError struct{ Items []Conflict }

// Conflict is an item that changed after it was read.
type Conflict struct {
	Index int // in Edit.Items, from zero
	Key   Key
	// Current is the item as it is now, or nil when it does not exist.
	Current *Item
}

func (e *ConflictError) Error() string {
	text := e.Items[0].Key.String() + " changed after it was read"
	if more := len(e.Items) - 1; more > 0 {
		text += fmt.Sprintf(" (and %d more)", more)
	}
	return text
}

// Commit makes the changes of an edit in a new batch: all of them, or none. The zones that
// result are checked (specs/005, "Validação de zonas"), but only for what the edit itself makes
// wrong: what servers did at the same time may have left a zone that Commit would not accept,
// and it must be possible to repair it step by step.
//
// Errors:
//   - *ConflictError: an item changed after it was read. It comes before any check of the values;
//   - *InvalidError: the edit has something wrong, by item and field;
//   - ErrCommitUnknown: the edit may be there, whole, after the server restarts. Whoever asked
//     for it must be told;
//   - any other, such as ErrFull, ErrWritesStopped and ErrClock: the edit is right and could not
//     be written.
//
// Except with ErrCommitUnknown, after an error nothing changed.
func (s *Store) Commit(ctx context.Context, e Edit) (Result, error) {
	if err := e.check(); err != nil {
		return Result{}, err
	}
	var result Result
	err := s.update(ctx, func(t *txn) error {
		var last Version
		if _, err := t.get("SELECT last FROM clock", nil, &last); err != nil {
			return err
		}
		now := s.now()
		version, err := nextVersion(last, now, s.id)
		if err != nil {
			return err
		}
		state, err := readOrigin(t, s.id)
		if err != nil {
			return err
		}
		ed := editor{applier: newApplier(t, s.keys, version), store: s}
		batch := Batch{BatchInfo: BatchInfo{
			Origin: s.id, Seq: state.highest + 1, Version: version, Author: e.Author, Source: e.Source,
			Time: time.UnixMilli(int64(milliseconds(now))).UTC(), //nolint:gosec // G115: at most maxVersionTime
		}}
		if batch.Changes, err = ed.changes(e.Items); err != nil {
			return err
		}
		changes, err := s.prepare(batch, true)
		if err != nil {
			return err
		}
		if err := ed.run(changes); err != nil {
			return err
		}
		result = Result{BatchInfo: batch.BatchInfo, Changed: ed.changed}
		return record(t, batch.BatchInfo, changes, state)
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

// check looks at what does not need the database. The rest is in prepare and in the editor.
func (e *Edit) check() error {
	switch {
	case len(e.Items) == 0:
		return invalidBatch(ErrNoItems)
	case len(e.Items) > MaxBatchItems:
		return invalidBatch(ErrTooManyItems)
	case !e.Source.known():
		return invalidBatch(fmt.Errorf("source: %w", ErrText))
	}
	var errs itemErrors
	for i, item := range e.Items {
		p := preparedChange{index: i, Change: Change{Key: item.Key}}
		if field, err := item.Key.check(); err != nil {
			errs.add(p, field, err)
		} else if item.Key.Kind == KindRRset && !item.Value.IsZero() && !item.Key.Type.Editable() {
			errs.add(p, "type", ErrNotEditable)
		}
	}
	return errs.err()
}

// editor applies an edit of this server.
type editor struct {
	*applier
	store *Store
}

// changes compares the versions read with the current ones, and makes the changes of the batch.
func (e *editor) changes(items []EditItem) ([]Change, error) {
	out := make([]Change, len(items))
	var conflicts []Conflict
	var errs itemErrors
	for i, item := range items {
		key := item.Key.normalized()
		r, err := e.load(key)
		if err != nil {
			return nil, err
		}
		floor, ownersExist, err := e.ownersOf(key)
		if err != nil {
			return nil, err
		}
		exists := ownersExist && r.exists(key)
		var current Version
		if exists {
			current = r.version
		}
		if item.Base != current {
			conflict := Conflict{Index: i, Key: key}
			if exists {
				found, err := e.store.listItems(e.t, key.query())
				if err != nil {
					return nil, err
				}
				conflict.Current = &found[0]
			}
			conflicts = append(conflicts, conflict)
			continue
		}

		c := Change{Key: key, Op: OpPut, Value: item.Value, Private: item.Private, PreviousVersion: r.known(floor)}
		switch {
		case item.Value.IsZero():
			c.Op = OpDelete
			if !exists {
				errs.add(preparedChange{index: i, Change: c}, "", ErrNotExist)
			}
		case kinds[key.Kind].owner && !exists && r.floor.IsZero():
			c.Op = OpCreate
		case kinds[key.Kind].owner && !exists:
			c.Op = OpRecreate
		case item.Private == nil && exists && r.private != nil:
			if c.Private, err = e.keys.open(key.privateRef(), r.private); err != nil {
				return nil, err
			}
		}
		if c.Previous, err = e.store.decode(key, r.value); err != nil {
			return nil, err
		}
		out[i] = c
	}
	if len(conflicts) > 0 {
		return nil, &ConflictError{Items: conflicts}
	}
	return out, errs.err()
}

// run applies the changes and checks what results.
func (e *editor) run(changes []preparedChange) error {
	if err := e.apply(changes); err != nil {
		return err
	}
	if err := e.checkNames(changes); err != nil {
		return err
	}
	if err := e.settle(); err != nil {
		return err
	}
	return e.checkTargets(changes)
}

// checkNames checks, between apply and settle, that each item has where to be and that no set
// was put at a name with an incompatible one. A set that had already lost to another one does
// not count: the name was like that before, and stays like that.
func (e *editor) checkNames(changes []preparedChange) error {
	var errs itemErrors
	clash := map[Key]bool{}
	for _, c := range changes {
		_, ownersExist, err := e.ownersOf(c.Key)
		if err != nil {
			return err
		}
		if !ownersExist {
			errs.add(c, "", ErrNoOwner)
			continue
		}
		if c.Key.Kind != KindRRset || c.Op == OpDelete {
			continue
		}
		name := c.Key
		name.Type = 0
		wrong, checked := clash[name]
		if !checked {
			sets, err := e.setsOf(name)
			if err != nil {
				return err
			}
			active := sets[:0]
			for _, set := range sets {
				if set.active {
					active = append(active, set)
				}
			}
			cname, others := newestOf(active)
			wrong = !cname.IsZero() && !others.IsZero()
			clash[name] = wrong
		}
		if wrong {
			errs.add(c, "type", ErrWithCNAME)
		}
	}
	return errs.err()
}

// checkTargets checks that no NS, MX or SRV of the edit leads to a CNAME of its zone, and that
// no CNAME of the edit is where one of them leads.
func (e *editor) checkTargets(changes []preparedChange) error {
	var errs itemErrors
	aliases := map[Key]map[dns.Name]preparedChange{} // the CNAMEs put in each zone
	for _, c := range changes {
		if c.Key.Kind != KindRRset || c.Op == OpDelete {
			continue
		}
		switch zone := c.Key.zoneKey(); c.Key.Type {
		case dns.TypeCNAME:
			if aliases[zone] == nil {
				aliases[zone] = map[dns.Name]preparedChange{}
			}
			aliases[zone][c.Key.Name] = c
		case dns.TypeNS, dns.TypeMX, dns.TypeSRV:
			for r := range c.Value.RRset.Records() {
				target, _ := dns.DataTarget(c.Key.Type, r.Data)
				if !target.IsSubdomainOf(c.Key.Zone) {
					continue
				}
				alias := c.Key
				alias.Name, alias.Type = target.Lower(), dns.TypeCNAME
				found, err := e.t.get("SELECT 1 FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ? "+
					"AND active = 1 AND value IS NOT NULL", alias.rrsetArgs(), new(int))
				if err != nil {
					return err
				}
				if found {
					errs.add(c, "value", ErrTargetCNAME)
					break
				}
			}
		}
	}
	for zone, names := range aliases {
		err := e.t.each("SELECT type, value FROM rrset INDEXED BY rrset_with_target WHERE zone = ? AND view = ? AND type IN (2, 15, 33) "+
			"AND active = 1 AND value IS NOT NULL", []any{nameKey(zone.Zone), zone.View},
			func(scan func(...any) error) error {
				var t dns.Type
				var value []byte
				if err := scan(&t, &value); err != nil {
					return err
				}
				raw, _ := splitRRset(value)
				for _, d := range raw.Data {
					target, hasTarget := dns.DataTarget(t, d)
					if c, ok := names[target.Lower()]; ok && hasTarget {
						errs.add(c, "name", ErrTargetCNAME)
						delete(names, target.Lower()) // one error for each
					}
				}
				return nil
			})
		if err != nil {
			return err
		}
	}
	return errs.err()
}
