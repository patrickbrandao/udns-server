package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Edit is a group of changes asked for in this server.
type Edit struct {
	Author string // the account, or what acted for it
	Source Source
	Items  []EditItem
	// Allowed, if there is one, says whether who asks may still make the edit: see permitted.
	Allowed func(context.Context) error `json:"-"`
}

// permitted calls the function Allowed of who asks for a change, which refuses it with its own error. It is called in the turn
// of the change to be written, before anything is compared or read for it: everything that was confirmed before is in the
// database, and was announced to the subscriptions, and nothing else is written until the change is. So a permission that is
// taken away is either gone for this change, or was there when it was made. The function may read the store, and not write:
// it would wait for itself. Its readings need turns of their own, so the one of the transaction is given back meanwhile (see
// inTurn). What this server does by itself has no such function, nor do the batches of Apply.
func (s *Store) permitted(ctx context.Context, allowed func(context.Context) error) error {
	if allowed == nil {
		return nil
	}
	defer s.outOfTurn()()
	return allowed(ctx)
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
	// Current is the item as it is now, or nil when it does not exist. In a batch with many large conflicts,
	// Current.Value is loaded only while the total stays within MaxBatchSize; the remaining conflicts keep
	// Key and Version without loading the value.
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
// result are checked as a whole by dns.NewZone (specs/005, zone validation), but the edit is
// only refused for what it makes wrong itself: what servers did at the same time may have left a
// zone with problems. They do not stop the other edits, such as the renewal of a certificate, and
// can be repaired step by step. Result.Warnings has them.
//
// Errors:
//   - *ConflictError: an item changed after it was read. It comes before any check of the values;
//   - *InvalidError: the edit has something wrong, by item and field;
//   - ErrCommitUnknown: the edit may be there, whole, after the server restarts. Whoever asked
//     for it must be told;
//   - the one of Edit.Allowed, before all the ones of the items;
//   - ErrNotSigned: the Signer failed for a zone that was signed until now; see SetSigner;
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
	return s.edit(ctx, e.Author, e.Source, false, func(*editor) ([]EditItem, error) { return e.Items, s.permitted(ctx, e.Allowed) })
}

// Preview does the same as Commit and then undoes it: nothing is written, and no zone is signed. It returns
// what Commit would change and, in Result.Problems, what it would be refused for, instead of an
// *InvalidError. The other errors are the ones of Commit, also *ConflictError. Result.BatchInfo is zero.
func (s *Store) Preview(ctx context.Context, e Edit) (Result, error) {
	return s.edit(ctx, e.Author, e.Source, true, func(*editor) ([]EditItem, error) { return e.Items, s.permitted(ctx, e.Allowed) })
}

// edit makes a batch with the items that the function returns, which sees the database as the batch will find
// it. With dry, it undoes everything at the end.
func (s *Store) edit(ctx context.Context, author string, source Source, dry bool, items func(*editor) ([]EditItem, error)) (Result, error) {
	return s.editWithOptions(ctx, author, source, dry, true, items, nil)
}

func (s *Store) editWithOptions(ctx context.Context, author string, source Source, dry, refuseSign bool, items func(*editor) ([]EditItem, error), onRenewed func(*renewal, []foundProblem)) (Result, error) {
	var result Result
	run := s.update
	if dry {
		run = s.rehearse
	}
	err := run(ctx, func(t *txn) error {
		var last Version
		if _, err := t.get("SELECT last FROM clock", nil, &last); err != nil {
			return err
		}
		now := s.now()
		selfID := s.ServerID()
		version, err := nextVersion(last, now, selfID)
		if err != nil {
			return err
		}
		state, err := readOrigin(t, selfID)
		if err != nil {
			return err
		}
		if state.highest >= maxSequence {
			return fmt.Errorf("this server has used its last number of batch: %w", ErrIdentity)
		}
		ed := editor{applier: s.newApplier(t, version), store: s}
		defer ed.clearOpenedPrivate()
		e := Edit{Author: author, Source: source}
		if e.Items, err = items(&ed); err != nil {
			return err
		}
		if err := e.check(); err != nil {
			return err
		}
		batch := Batch{BatchInfo: BatchInfo{
			Origin: selfID, Seq: state.highest + 1, Version: version, Author: e.Author, Source: e.Source,
			Time: time.UnixMilli(int64(milliseconds(now))).UTC(), //nolint:gosec // G115: at most maxVersionTime
		}}
		if batch.Changes, err = ed.changes(e.Items); err != nil {
			return err
		}
		result.show(batch.Changes)
		changes, err := s.prepare(batch, true)
		if err != nil {
			return err
		}
		for i := range changes { // as they are kept
			batch.Changes[i] = changes[i].Change
		}
		result.show(batch.Changes)
		if err := ed.run(changes); err != nil {
			return err
		}
		next, problems, err := s.renew(ed.applier, changes)
		if err != nil {
			return err
		}
		if onRenewed != nil {
			onRenewed(next, problems)
		}
		// Rejected and Undone have nothing: an edit has no value that this version does not accept, and
		// is made on the creations that are here.
		result.Changed, result.Crowded = ed.changed, ed.crowded
		if result.Warnings, err = judge(ed.applier, changes, problems); err != nil || dry {
			return err
		}
		result.BatchInfo, result.Ahead = batch.BatchInfo, ahead(version, now)
		if result.NotSigned, err = s.sign(ctx, next, refuseSign); err != nil {
			return err
		}
		published := next.publishedKeys(result.Changed)
		nextCertSummaries, certSummariesChanged, err := s.nextDefaultZoneCertSummaries(t, ed.defaultCertDirty)
		if err != nil {
			return err
		}
		t.confirmed = func() {
			if certSummariesChanged {
				s.storeDefaultZoneCertSummaries(nextCertSummaries)
			}
			s.publish(next.copies(), published)
		}
		return ed.record(batch.BatchInfo, changes, state)
	})
	var invalid *InvalidError
	if dry && errors.As(err, &invalid) {
		result.Problems, err = invalid.Items, nil
	}
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

// show fills Result.Changes, without the private parts.
func (r *Result) show(changes []Change) {
	r.Changes = slices.Clone(changes)
	for i := range r.Changes {
		c := &r.Changes[i]
		c.Private, c.PrivateOmitted = nil, len(c.Private) > 0
	}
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
		} else if item.Key.Kind == KindGroupRRset && !item.Value.IsZero() && (item.Key.Type == dns.TypeSOA || !item.Key.Type.Editable()) {
			errs.add(p, "type", dns.ErrGroupTypeForbidden)
		}
	}
	return errs.err()
}

// editor applies an edit of this server.
type editor struct {
	*applier
	store         *Store
	openedPrivate [][]byte // plaintext private buffers opened by keys.open; zeroed on edit exit (D-0064)
}

func (e *editor) clearOpenedPrivate() {
	for _, buf := range e.openedPrivate {
		clear(buf)
	}
	e.openedPrivate = nil
}

// changes compares the versions read with the current ones, and makes the changes of the batch.
func (e *editor) changes(items []EditItem) ([]Change, error) {
	type pendingConflict struct {
		index   int
		key     Key
		exists  bool
		version Version
		size    int
	}
	var pending []pendingConflict
	for i, item := range items {
		key := item.Key.normalized()
		_, ownersExist, err := e.ownersOf(key)
		if err != nil {
			return nil, err
		}
		if ownersExist && (key.Kind == KindRRset || key.Kind == KindGenerateRule) && key.View != "" {
			if ownersExist, err = e.viewActive(key.zoneKey()); err != nil {
				return nil, err
			}
		}
		ver, itemExists, valSize, err := e.loadVersion(key)
		if err != nil {
			return nil, err
		}
		if itemExists && key.Kind == KindZone && key.View != "" {
			if itemExists, err = e.viewActive(key); err != nil {
				return nil, err
			}
		}
		exists := ownersExist && itemExists
		var current Version
		if exists {
			current = ver
		}
		if item.Base != current {
			pending = append(pending, pendingConflict{index: i, key: key, exists: exists, version: current, size: valSize})
		}
	}
	if len(pending) > 0 {
		conflicts := make([]Conflict, len(pending))
		loaded := 0
		for i, p := range pending {
			c := Conflict{Index: p.index, Key: p.key}
			if p.exists {
				if loaded == 0 || loaded+p.size <= MaxBatchSize {
					found, err := e.store.listItems(e.t, p.key.query())
					if err != nil {
						return nil, err
					}
					c.Current = &found[0]
					loaded += max(p.size, found[0].Value.size())
				} else {
					cur := &Item{Key: p.key, Version: p.version}
					if r, ok := e.owners[p.key]; ok {
						cur.Newest = r.newest
					}
					c.Current = cur
				}
			}
			conflicts[i] = c
		}
		return nil, &ConflictError{Items: conflicts}
	}

	out := make([]Change, len(items))
	// created returns the creation of a zone or an account under which this batch is made: if it
	// does not exist, the batch has to create it.
	created := func(has bool, owner Key) (Version, error) {
		if !has {
			return Version{}, nil
		}
		if owner.Kind == KindZone && owner.View != "" {
			active, err := e.viewActive(owner)
			if err != nil || !active {
				return e.version, err
			}
		}
		r, err := e.load(owner)
		if err == nil && !r.exists(owner) {
			return e.version, nil
		}
		return r.created, err
	}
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
		if ownersExist && (key.Kind == KindRRset || key.Kind == KindGenerateRule) && key.View != "" {
			if ownersExist, err = e.viewActive(key.zoneKey()); err != nil {
				return nil, err
			}
		}
		itemExists := r.exists(key)
		if itemExists && key.Kind == KindZone && key.View != "" {
			if itemExists, err = e.viewActive(key); err != nil {
				return nil, err
			}
		}
		exists := ownersExist && itemExists

		knownFloor := newer(newer(floor.Zone, floor.Account), floor.Group)
		decodePrevious := true
		if key.View != "" && kinds[key.Kind].zone {
			defKey := ZoneKey(key.Zone)
			def, err := e.load(defKey)
			if err != nil {
				return nil, err
			}
			knownFloor = newer(knownFloor, def.floor)
			if !def.exists(defKey) || r.version.Less(def.floor) || r.on.Zone.Less(def.floor) {
				decodePrevious = false
			}
		}
		c := Change{Key: key, Op: OpPut, Value: item.Value, Private: item.Private, PreviousVersion: r.known(knownFloor)}
		if key.Kind == KindRRset && key.View == "" && !item.Value.IsZero() &&
			(item.Value.Meta == nil || item.Value.Meta.IsZero()) &&
			(item.Value.Raw == nil || len(item.Value.Raw.Meta) == 0) {
			if zRow, zerr := e.load(key.zoneKey()); zerr == nil && len(zRow.value) > 0 && bytes.Contains(zRow.value, []byte(`"rrset_meta"`)) {
				if _, hasLegacy := ParseZoneData(zRow.value).RRsetMeta[RRsetMetaKey(key.Name, key.Type)]; hasLegacy {
					c.Value.Meta = nil
					switch {
					case c.Value.RRset != nil:
						rawCopy := rawOf(c.Value.RRset)
						rawCopy.Meta = json.RawMessage(`{}`)
						c.Value.Raw = rawCopy
					case c.Value.Raw != nil:
						rawCopy := *c.Value.Raw
						rawCopy.Meta = json.RawMessage(`{}`)
						c.Value.Raw = &rawCopy
					}
				}
			}
		}
		if c.Created.Zone, err = created(key.hasZoneOwner(), key.zoneKey()); err != nil {
			return nil, err
		}
		if c.Created.Account, err = created(kinds[key.Kind].account, key.accountKey()); err != nil {
			return nil, err
		}
		if c.Created.Group, err = created(kinds[key.Kind].group, key.groupKey()); err != nil {
			return nil, err
		}
		switch {
		case item.Value.IsZero():
			c.Op = OpDelete
			if key.Kind == KindZone || key.Kind == KindRecordGroup {
				c.Seen = r.newest
			}
			if !exists {
				errs.add(preparedChange{index: i, Change: c}, "", ErrNotExist)
			}
		case kinds[key.Kind].owner && !exists && r.floor.IsZero() && r.created.IsZero():
			c.Op = OpCreate
		case kinds[key.Kind].owner && !exists:
			c.Op = OpRecreate
		case item.Private == nil && exists && r.missing:
			errs.add(preparedChange{index: i, Change: c}, "private", ErrPrivateMissing)
		case item.Private == nil && exists && r.private != nil:
			if c.Private, err = e.keys.open(key.privateRef(), r.private); err != nil {
				return nil, err
			}
			e.openedPrivate = append(e.openedPrivate, c.Private)
		}
		if decodePrevious {
			if c.Previous, err = e.store.decodeWithMeta(key, r.value, r.meta); err != nil {
				return nil, err
			}
		}
		out[i] = c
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
	checkViewZones := map[dns.Name]struct{}{}
	checkGenerateZones := map[Key]struct{}{}
	for _, c := range changes {
		_, ownersExist, err := e.ownersOf(c.Key)
		if err != nil {
			return err
		}
		if ownersExist && (c.Key.Kind == KindRRset || c.Key.Kind == KindGenerateRule) && c.Key.View != "" {
			if ownersExist, err = e.viewActive(c.Key.zoneKey()); err != nil {
				return err
			}
		}
		if !ownersExist {
			errs.add(c, "", ErrNoOwner)
		}
		if c.Key.Kind == KindGenerateRule && c.Op != OpDelete && ownersExist {
			defKey := ZoneKey(c.Key.Zone)
			def, err := e.load(defKey)
			if err != nil {
				return err
			}
			if !def.exists(defKey) {
				errs.add(c, "", ErrNoOwner)
			} else if kind := NormalizeZoneKind(ParseZoneData(def.value).Kind); kind != ZoneKindPrimary {
				errs.add(c, "", fmt.Errorf("%s (%s): %w", defKey, kind, ErrZoneReadOnly))
			} else {
				checkGenerateZones[c.Key.zoneKey()] = struct{}{}
			}
		}
		if c.Key.Kind == KindZone && c.Key.View != "" && c.Op != OpDelete {
			defKey := ZoneKey(c.Key.Zone)
			def, err := e.load(defKey)
			if err != nil {
				return err
			}
			if !def.exists(defKey) {
				errs.add(c, "", ErrViewNoDefaultZone)
			} else {
				checkViewZones[c.Key.Zone] = struct{}{}
				if vd, verr := ParseViewData(c.Value.Data); verr == nil && len(vd.RecordGroups) > 0 {
					defZD := ParseZoneData(def.value)
					if kind := NormalizeZoneKind(defZD.Kind); kind != ZoneKindPrimary {
						errs.add(c, "value", fmt.Errorf("%s (%s): %w", defKey, kind, ErrZoneReadOnly))
					} else if defZD.AliasOf != "" {
						errs.add(c, "value", ErrAliasReadOnly)
					}
				}
			}
		}
		if c.Key.Kind == KindGroupRRset && c.Op != OpDelete && c.Key.Name.IsRoot() && c.Key.Type == dns.TypeNS {
			grp, err := e.load(c.Key.groupKey())
			if err != nil {
				return err
			}
			if grp.exists(c.Key.groupKey()) && !ParseRecordGroupData(grp.value).AllowApexNS {
				errs.add(c, "type", dns.ErrGroupApexNSForbidden)
			}
		}
	}
	if len(errs) > 0 {
		return errs.err()
	}
	if err := e.settle(); err != nil {
		return err
	}
	// Refuse disabling allow_apex_ns on a Record Group while an apex NS RRset still exists in it.
	if e.hasRecordGroups {
		for _, c := range changes {
			if c.Key.Kind == KindRecordGroup && c.Op != OpDelete && !ParseRecordGroupData(c.Value.Data).AllowApexNS {
				hasApexNS, err := e.t.get(
					"SELECT 1 FROM group_rrset WHERE id = ? AND name = x'' AND type = ? AND value IS NOT NULL LIMIT 1",
					[]any{c.Key.ID, int64(dns.TypeNS)}, new(int),
				)
				if err != nil {
					return err
				}
				if hasApexNS {
					errs.add(c, "value", dns.ErrGroupApexNSForbidden)
				}
			}
		}
	}
	// Enforce MaxViewsPerZone after settle has persisted updated owner rows in the transaction.
	for z := range checkViewZones {
		def, err := e.load(ZoneKey(z))
		if err != nil {
			return err
		}
		var count int
		if _, err := e.t.get(
			"SELECT count(*) FROM item WHERE kind = 'zone' AND zone = ? AND view <> '' AND created <> zeroblob(16) AND created >= ?",
			[]any{nameKey(z), def.floor.bytes()}, &count,
		); err != nil {
			return err
		}
		if count > MaxViewsPerZone {
			for _, c := range changes {
				if c.Key.Kind == KindZone && c.Key.Zone == z && c.Key.View != "" && c.Op.creates() {
					errs.add(c, "", ErrTooManyViews)
				}
			}
		}
	}
	// Enforce MaxGenerateRulesPerZone (128) per (zone, view) after settle (specs/023 §1).
	for zk := range checkGenerateZones {
		var count int
		if _, err := e.t.get(
			"SELECT count(*) FROM item WHERE kind = 'generate-rule' AND zone = ? AND view = ? AND value IS NOT NULL",
			[]any{nameKey(zk.Zone), zk.View}, &count,
		); err != nil {
			return err
		}
		if count > MaxGenerateRulesPerZone {
			for _, c := range changes {
				if c.Key.Kind == KindGenerateRule && c.Key.zoneKey() == zk && c.Op != OpDelete {
					errs.add(c, "", ErrGenerateLimit)
				}
			}
		}
	}
	if len(errs) > 0 {
		return errs.err()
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
func judge(a *applier, changes []preparedChange, problems []foundProblem) (warnings []ZoneProblem, err error) {
	var errs itemErrors
	b := blamer{applier: a, byName: map[Key][]preparedChange{}, editedZones: map[dns.Name]bool{}}
	for _, c := range changes {
		name := c.Key
		name.Type = 0
		b.byName[name] = append(b.byName[name], c)
		if c.Key.hasZoneOwner() {
			b.editedZones[c.Key.Zone.Lower()] = true
		}
	}
	for _, p := range problems {
		edited := errors.Is(p.Err, dns.ErrWildcardNS) && b.edited(p)
		switch {
		case p.Warning && !p.isNew:
		case p.Warning || (!p.isNew && !edited) || !b.blame(&errs, p):
			warnings = append(warnings, p.ZoneProblem)
		}
	}
	return warnings, errs.err()
}

// edited reports whether the edit creates or modifies the set that p is about.
func (b *blamer) edited(p foundProblem) bool {
	at := Key{Kind: KindRRset, Zone: p.Zone.Zone, View: p.Zone.View, Name: p.Name}
	return slices.ContainsFunc(b.byName[at], func(c preparedChange) bool {
		return c.Key.Type == p.Type && c.Op != OpDelete
	})
}

// blamer finds the items of an edit that made a problem.
type blamer struct {
	*applier
	byName      map[Key][]preparedChange // by the key of a set without the type
	editedZones map[dns.Name]bool        // lower-case zones directly touched by changes
}

// blame adds the error of a new problem to each item that made it: the set that has it, or the
// deletion that brought that set back, and the ones at the name that it leads to. When there are
// none, as when the deletion of a delegation or a new wildcard uncovers an alias, the error is of
// the edit as a whole. It returns false if the problem belongs to a dependent zone not directly
// edited by this batch (degrading it to a warning per D-0017), or if the zone was created over
// sets that were waiting for it and the problem was already in them.
func (b *blamer) blame(errs *itemErrors, p foundProblem) bool {
	if !b.editedZones[p.Zone.Zone.Lower()] {
		return false
	}
	before := len(*errs)
	at := Key{Kind: KindRRset, Zone: p.Zone.Zone, View: p.Zone.View, Name: p.Name}
	for _, c := range b.byName[at] {
		if c.Key.Type == p.Type {
			errs.add(c, "value", &p.Problem)
		} else if b.revived(c, p.Type) {
			errs.add(c, "name", revivalError(p.Type, &p.Problem))
		}
	}
	if at.Name = p.Target.Lower(); p.Field != "" && at.Name != p.Name {
		for _, c := range b.byName[at] {
			if b.revived(c, dns.TypeCNAME) {
				errs.add(c, "name", revivalError(dns.TypeCNAME, &p.Problem))
			} else {
				errs.add(c, "name", &p.Problem)
			}
		}
	}
	if len(*errs) > before {
		return true
	}
	if p.created {
		return false
	}
	*errs = append(*errs, &ItemError{Index: -1, Key: p.Zone, Err: &p.Problem})
	return true
}

// revived reports whether the change c, a deletion, brought back the set of type t at the same
// name, which was inactive: a CNAME comes back when the others go, and the others when it goes. A
// set that changed and is not in the edit can only have come back: run refuses an edit that makes
// one inactive.
func (b *blamer) revived(c preparedChange, t dns.Type) bool {
	if c.Op != OpDelete || (c.Key.Type == dns.TypeCNAME) == (t == dns.TypeCNAME) {
		return false
	}
	set, name := c.Key, c.Key
	set.Type, name.Type = t, 0
	if slices.ContainsFunc(b.byName[name], func(other preparedChange) bool { return other.Key == set }) {
		return false
	}
	_, changed := b.seen[set]
	return changed
}

// revivalError tells who deletes a set, and sees no other at the name, where the problem comes from.
func revivalError(t dns.Type, p *dns.Problem) error {
	return fmt.Errorf("the deletion would bring back the inactive %s records of this name; delete them in the same edit, "+
		"or solve this first: %w", t, p)
}
