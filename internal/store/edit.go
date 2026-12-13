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
	// Private is the new private part. Nil keeps the one that the item has, and the edit is refused
	// with ErrPrivateMissing while that one has not arrived; an empty one that is not nil removes it.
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
// result are checked as a whole by dns.NewZone (specs/005, "Validação de zonas"), but the edit is
// only refused for what it makes wrong itself: what servers did at the same time may have left a
// zone with problems. They do not stop the other edits, such as the renewal of a certificate, and
// can be repaired step by step. Result.Warnings has them.
//
// Errors:
//   - *ConflictError: an item changed after it was read. It comes before any check of the values;
//   - *InvalidError: the edit has something wrong, by item and field;
//   - ErrCommitUnknown: the edit may be there, whole, after the server restarts. Whoever asked
//     for it must be told;
//   - any other, such as ErrFull, ErrWritesStopped, ErrClock and ErrIdentity: the edit is right and
//     could not be written.
//
// When Result.Ahead is more than 24 hours, the other servers only take the batch once their clocks
// are that near to it: this server has seen, or its clock had, a time that is wrong.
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
		if state.highest >= maxSequence {
			return fmt.Errorf("this server has used its last number of batch: %w", ErrIdentity)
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
		zones, problems, err := s.renew(ed.applier, changes)
		if err != nil {
			return err
		}
		result = Result{BatchInfo: batch.BatchInfo, Changed: ed.changed, Ahead: ahead(version, now)}
		if result.Warnings, err = judge(changes, problems); err != nil {
			return err
		}
		t.confirmed = func() { s.publish(zones, result.Changed) }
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
	// created returns the creation of a zone or an account under which this batch is made: if it
	// does not exist, the batch has to create it.
	created := func(has bool, owner Key) (Version, error) {
		if !has {
			return Version{}, nil
		}
		r, err := e.load(owner)
		if err == nil && !r.exists(owner) {
			return e.version, nil
		}
		return r.created, err
	}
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

		c := Change{Key: key, Op: OpPut, Value: item.Value, Private: item.Private, PreviousVersion: r.known(newer(floor.Zone, floor.Account))}
		if c.Created.Zone, err = created(kinds[key.Kind].zone, key.zoneKey()); err != nil {
			return nil, err
		}
		if c.Created.Account, err = created(kinds[key.Kind].account, key.accountKey()); err != nil {
			return nil, err
		}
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
		case item.Private == nil && exists && r.missing:
			errs.add(preparedChange{index: i, Change: c}, "private", ErrPrivateMissing)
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

// run applies the changes, and checks that each item has where to be and that no set takes
// another one, of an incompatible type, out of its name.
func (e *editor) run(changes []preparedChange) error {
	if err := e.apply(changes); err != nil {
		return err
	}
	var errs itemErrors
	for _, c := range changes {
		_, ownersExist, err := e.ownersOf(c.Key)
		if err != nil {
			return err
		}
		if !ownersExist {
			errs.add(c, "", ErrNoOwner)
		}
	}
	if len(errs) > 0 {
		return errs.err()
	}
	if err := e.settle(); err != nil {
		return err
	}
	// Between servers, the newest one takes the name (D-0017), and so the zone never has both: it
	// is here, and not in the zone, that an edit of one server shows that it would do that. What
	// was not active before does not count: the name was like that, and stays like that.
	names := map[Key]struct{}{} // keys of sets without the type
	for _, k := range e.lost {
		k.Type = 0
		names[k] = struct{}{}
	}
	for _, c := range changes {
		name := c.Key
		name.Type = 0
		if _, ok := names[name]; ok && c.Op != OpDelete {
			errs.add(c, "type", &dns.Problem{Name: name.Name, Type: dns.TypeCNAME, Err: dns.ErrCNAMEAlone})
		}
	}
	return errs.err()
}

// judge tells the problems that an edit is refused for from the ones that it returns as warnings.
func judge(changes []preparedChange, problems []foundProblem) (warnings []ZoneProblem, err error) {
	var errs itemErrors
	byName := map[Key][]preparedChange{} // by the key of a set without the type
	for _, c := range changes {
		name := c.Key
		name.Type = 0
		byName[name] = append(byName[name], c)
	}
	for _, p := range problems {
		switch {
		case p.Warning && !p.isNew:
		case p.Warning || !p.isNew || !errs.blame(byName, p):
			warnings = append(warnings, p.ZoneProblem)
		}
	}
	return warnings, errs.err()
}

// blame adds the error of a new problem to each item that made it: the set that has it, and the
// ones at the name that it leads to. When there are none, as when the deletion of a delegation or
// a new wildcard uncovers an alias, the error is of the edit as a whole. It returns false if the
// zone was created over sets that were waiting for it, and the problem was already in them.
func (e *itemErrors) blame(byName map[Key][]preparedChange, p foundProblem) bool {
	before := len(*e)
	at := Key{Kind: KindRRset, Zone: p.Zone.Zone, View: p.Zone.View, Name: p.Name}
	for _, c := range byName[at] {
		if c.Key.Type == p.Type {
			e.add(c, "value", &p.Problem)
		}
	}
	if at.Name = p.Target.Lower(); p.Field != "" && at.Name != p.Name {
		for _, c := range byName[at] {
			e.add(c, "name", &p.Problem)
		}
	}
	if len(*e) > before {
		return true
	}
	if p.created {
		return false
	}
	*e = append(*e, &ItemError{Index: -1, Key: p.Zone, Err: &p.Problem})
	return true
}
