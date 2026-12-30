package store

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// RestoreScope says what a restoration brings back. Only sets of records come back.
type RestoreScope string

// Scopes.
const (
	// RestoreSet is one set of a batch: Restore.Name and Restore.Type. Of a batch that deleted the zone,
	// it is any set that the zone had right before the deletion.
	RestoreSet RestoreScope = "rrset"
	// RestoreBatch is every set of the zone that a batch changed. Of a batch that deleted the zone, they are all
	// the ones that the zone had.
	RestoreBatch RestoreScope = "batch"
	// RestoreInstant is the whole zone as it was right after a batch or, with VersionAt, at any instant: see
	// ZoneAt.
	RestoreInstant RestoreScope = "instant"
)

// Restore asks for older values of the sets of records of a zone that exists.
type Restore struct {
	Author string
	Source Source
	Zone   Key
	Scope  RestoreScope
	// Batch is the version of a batch of the history; with RestoreInstant, any version.
	Batch Version
	Name  dns.Name // only of RestoreSet, as Type
	Type  dns.Type
	// After asks for the values that the batch wrote, for what lost to another change, and not for the ones from
	// before it. It means nothing to RestoreInstant.
	After bool
	// Newest is Restoration.Newest of the preview. Store.Restore is refused with a *ConflictError if it is
	// not Item.Newest of the zone any more. PreviewRestore does not look at it.
	Newest Version
	// Allowed is as in Edit.
	Allowed func(context.Context) error `json:"-"`
}

// Restoration is what a restoration did, or would do.
type Restoration struct {
	Result
	// Newest is Item.Newest of the zone: after the restoration or, in a preview, now. Only what was seen in a
	// preview can be written: see Restore.Newest.
	Newest Version
	// Later has the sets asked for that changed after the batch, in the order of their keys, also the ones that
	// have the old value again. The restoration takes these changes away. It is nil with RestoreInstant, and with
	// RestoreBatch on the batch that deleted the zone: they take away everything that came later.
	Later []LaterChange
	// NotRestored has what was asked for and does not come back, in the order of the keys. It may have TSIG keys
	// and permissions, which not everybody who may restore may see.
	NotRestored []NotRestored
}

// LaterChange is a set that changed after the batch that is being restored.
type LaterChange struct {
	Key     Key
	Version Version // of the last change, which may be the deletion of the zone
}

// NotRestored is an item that does not come back.
type NotRestored struct {
	Key Key
	Err error // ErrNotRestorable or ErrWasInactive
}

// Errors of a restoration.
var (
	// ErrNotRestorable: the item is not a set of records. Private parts are never in the history, and the rest of
	// the item stays with the one that it has.
	ErrNotRestorable = errors.New("only records are restored; keys, secrets, permissions and settings stay as they are now")
	// ErrWasInactive: the set was in the database and not in the answers, because of other records at its name.
	// Both could not come back in one batch.
	ErrWasInactive = errors.New("the records were not in use, because of others at the same name")
	// ErrNothingToRestore is in an *InvalidError.
	ErrNothingToRestore = errors.New("the zone already has these records; there is nothing to restore")
	ErrScope            = errors.New("unknown scope of restoration, or one without what it needs")
)

// RestoreTooLargeError is in an *InvalidError: a restoration is one batch, and does not fit. It is
// ErrTooManyItems or ErrBatchSize too.
type RestoreTooLargeError struct {
	Items int // how many sets it would change
	Err   error
	scope RestoreScope
}

func (e *RestoreTooLargeError) Error() string {
	part := "one batch at a time"
	if e.scope == RestoreBatch {
		part = "one set at a time"
	}
	return fmt.Sprintf("the restoration would change %d sets of records: %v; restore smaller parts, such as %s",
		e.Items, e.Err, part)
}

// Unwrap returns the limit that it passes.
func (e *RestoreTooLargeError) Unwrap() error { return e.Err }

// Restore writes older values of a zone in a new batch, as an edit with the same checks and the same errors as
// Commit, and with these: ErrNotFound when the zone, the batch or the set in it does not exist, or when the
// zone did not exist at that instant; ErrScope; and, in an *InvalidError, ErrNothingToRestore and
// *RestoreTooLargeError. The *ConflictError has the zone, with the index -1.
//
// What comes back is what the zone answered: a set that was not active, because of others of its name, does not.
// Restoring the batch of a restoration undoes it.
func (s *Store) Restore(ctx context.Context, r Restore) (Restoration, error) {
	return s.restore(ctx, r, false)
}

// PreviewRestore does the same as Restore and then undoes it, as Preview does for Commit. Result.Changes is nil
// when the restoration has more than MaxBatchItems.
func (s *Store) PreviewRestore(ctx context.Context, r Restore) (Restoration, error) {
	return s.restore(ctx, r, true)
}

func (s *Store) restore(ctx context.Context, r Restore, dry bool) (Restoration, error) {
	r.Zone, r.Name = r.Zone.normalized(), r.Name.Lower()
	switch _, err := r.Zone.check(); {
	case err != nil || r.Zone.Kind != KindZone:
		return Restoration{}, errors.Join(ErrKind, err)
	case r.Scope != RestoreSet && r.Scope != RestoreBatch && r.Scope != RestoreInstant, r.Scope == RestoreSet && r.Type == 0:
		return Restoration{}, ErrScope
	}
	out := restorer{Restore: r}
	result, err := s.edit(ctx, r.Author, r.Source, dry, func(e *editor) ([]EditItem, error) {
		out.editor = e
		if err := s.permitted(ctx, r.Allowed); err != nil {
			return nil, err
		}
		zone, err := e.load(r.Zone)
		if err != nil {
			return nil, err
		}
		alive := zone.exists(r.Zone)
		if alive && r.Zone.View != "" {
			if alive, err = e.viewActive(r.Zone); err != nil {
				return nil, err
			}
		}
		if !alive {
			return nil, fmt.Errorf("%s: %w", r.Zone, ErrNotFound)
		}
		defZone := zone
		if r.Zone.View != "" {
			defZone, err = e.load(ZoneKey(r.Zone.Zone))
			if err != nil {
				return nil, err
			}
		}
		if kind := NormalizeZoneKind(ParseZoneData(defZone.value).Kind); kind != ZoneKindPrimary {
			return nil, fmt.Errorf("%s (%s): %w", r.Zone, kind, ErrZoneReadOnly)
		}
		if out.out.Newest = zone.newest; !dry && r.Newest != zone.newest {
			return nil, e.zoneConflict(r.Zone)
		}
		return out.items()
	})
	if err != nil {
		return Restoration{}, out.sized(err)
	}
	for _, p := range result.Problems {
		p.Err = out.sized(p.Err)
	}
	out.out.Result = result
	if !dry {
		out.out.Newest = result.Version
	}
	return out.out, nil
}

// restorer works out the edit of a restoration.
type restorer struct {
	*editor
	Restore
	out Restoration

	names      map[dns.Name][]target
	genTargets map[Key]Value
	count      int // of the items of the edit
}

// target is what a set is to be.
type target struct {
	key Key
	// value is the one that the set is to have, and be active; zero means that it is not to be in the answers.
	value Value
}

// sized says how many sets the restoration has, in the error of a batch that is too large.
func (r *restorer) sized(err error) error {
	var invalid *InvalidError
	switch {
	case errors.As(err, &invalid):
		for _, item := range invalid.Items {
			item.Err = r.sized(item.Err)
		}
	case err == ErrBatchSize || err == ErrTooManyItems: //nolint:errorlint // it is the reason itself, never wrapped
		return &RestoreTooLargeError{Items: r.count, Err: err, scope: r.Scope}
	}
	return err
}

func (r *restorer) items() ([]EditItem, error) {
	r.names = map[dns.Name][]target{}
	r.genTargets = map[Key]Value{}
	var err error
	if r.Scope == RestoreInstant {
		err = r.instant(r.Batch)
	} else {
		err = r.batch()
	}
	if err != nil {
		return nil, err
	}
	var items []EditItem
	for name, targets := range r.names {
		found, err := r.name(name, targets)
		if err != nil {
			return nil, err
		}
		items = append(items, found...)
	}
	for k, want := range r.genTargets {
		cur, err := r.load(k)
		if err != nil {
			return nil, err
		}
		exists := cur.exists(k)
		if want.IsZero() {
			if exists {
				items = append(items, EditItem{Key: k, Base: cur.version})
			}
			continue
		}
		if exists && bytes.Equal(want.Data, cur.value) {
			continue
		}
		var base Version
		if exists {
			base = cur.version
		}
		items = append(items, EditItem{Key: k, Base: base, Value: want})
	}
	slices.SortFunc(items, func(a, b EditItem) int { return compareSets(a.Key, b.Key) })
	slices.SortFunc(r.out.Later, func(a, b LaterChange) int { return compareSets(a.Key, b.Key) })
	slices.SortStableFunc(r.out.NotRestored, func(a, b NotRestored) int { return compareSets(a.Key, b.Key) })
	if r.count = len(items); r.count == 0 {
		return nil, invalidBatch(ErrNothingToRestore)
	}
	return items, nil
}

func compareSets(a, b Key) int {
	return cmp.Or(a.Name.Compare(b.Name), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Account, b.Account),
		cmp.Compare(a.ID, b.ID))
}

func (r *restorer) add(t target) { r.names[t.key.Name] = append(r.names[t.key.Name], t) }

func (r *restorer) leave(k Key, why error) {
	r.out.NotRestored = append(r.out.NotRestored, NotRestored{Key: k, Err: why})
}

// instant asks for the whole zone as it was at a version.
func (r *restorer) instant(at Version) error {
	_, past, err := r.store.zoneAt(r.t, r.Zone, at, nil)
	if err != nil {
		return fmt.Errorf("at that instant: %w", err)
	}
	there := map[Key]struct{}{}
	for _, set := range past {
		there[set.Key] = struct{}{}
		r.add(r.was(set))
	}
	set := Key{Kind: KindRRset, Zone: r.Zone.Zone, View: r.Zone.View}
	err = r.t.each("SELECT name, type FROM rrset WHERE zone = ? AND view = ? AND value IS NOT NULL", set.rrsetArgs()[:2],
		func(scan func(...any) error) error {
			err := scan(nameColumn{&set.Name}, &set.Type)
			if _, ok := there[set]; !ok {
				r.add(target{key: set})
			}
			return err
		})
	if err != nil {
		return err
	}
	// Restore KindGenerateRule items belonging to (Zone, View) as they were at version at (specs/023).
	pastGen, err := generateRulesAt(r.t, r.Zone, at)
	if err != nil {
		return err
	}
	genThere := make(map[Key]struct{}, len(pastGen))
	for _, gr := range pastGen {
		genThere[gr.Key] = struct{}{}
		r.genTargets[gr.Key] = gr.Value
	}
	if err := r.t.each(
		"SELECT id FROM item WHERE kind = 'generate-rule' AND zone = ? AND view = ? AND account = '' AND value IS NOT NULL",
		[]any{nameKey(r.Zone.Zone), r.Zone.View},
		func(scan func(...any) error) error {
			var id string
			if err := scan(&id); err != nil {
				return err
			}
			k := GenerateRuleKey(r.Zone.Zone, r.Zone.View, id)
			if _, ok := genThere[k]; !ok {
				r.genTargets[k] = Value{}
			}
			return nil
		},
	); err != nil {
		return err
	}
	return r.t.each("SELECT DISTINCT kind, account, id FROM change WHERE zone = ? AND view = ? AND version > ? AND kind NOT IN ('rrset', 'generate-rule')",
		[]any{nameKey(r.Zone.Zone), r.Zone.View, at.bytes()}, func(scan func(...any) error) error {
			k := Key{Zone: r.Zone.Zone, View: r.Zone.View}
			err := scan(&k.Kind, &k.Account, &k.ID)
			r.leave(k, ErrNotRestorable)
			return err
		})
}

func generateRulesAt(t *txn, zone Key, at Version) ([]Item, error) {
	name := nameKey(zone.Zone)
	var minFloor Version
	if zone.View != "" {
		defData, defCreated, defFloor, err := zoneStateAt(t, name, "", at, Version{})
		if err != nil {
			return nil, err
		}
		if defData == nil || defCreated.Less(defFloor) {
			return nil, nil
		}
		minFloor = defFloor
	}
	data, created, floor, err := zoneStateAt(t, name, zone.View, at, minFloor)
	if err != nil {
		return nil, err
	}
	if data == nil || created.Less(floor) {
		return nil, nil
	}
	var out []Item
	err = t.each(`
		WITH past (id, version, value, zone_created) AS (
			SELECT id, version, value, zone_created FROM item WHERE kind = 'generate-rule' AND zone = ?1 AND view = ?2
			UNION ALL SELECT id, version, value, zone_created FROM change WHERE kind = 'generate-rule' AND zone = ?1 AND view = ?2
			UNION ALL SELECT id, previous_version, previous, min(previous_version, zone_created) FROM change
				WHERE kind = 'generate-rule' AND zone = ?1 AND view = ?2
		)
		SELECT id, max(version), value FROM past WHERE version <= ?3 AND zone_created >= ?4
		GROUP BY id ORDER BY id`,
		[]any{name, zone.View, at.bytes(), floor.bytes()},
		func(scan func(...any) error) error {
			var id string
			var ver Version
			var b []byte
			if err := scan(&id, &ver, &b); err != nil || b == nil {
				return err
			}
			out = append(out, Item{
				Key:     GenerateRuleKey(zone.Zone, zone.View, id),
				Version: ver,
				Value:   Value{Data: b},
				Active:  true,
			})
			return nil
		},
	)
	return out, err
}

// was returns the target of a set that was in the zone.
func (r *restorer) was(set pastSet) target {
	if set.wins {
		return target{key: set.Key, value: set.Value}
	}
	r.leave(set.Key, ErrWasInactive)
	return target{key: set.Key}
}

// batch asks for what the sets that a batch changed had before it, or for what it wrote.
func (r *restorer) batch() error {
	changes, err := r.store.readChanges(r.t, r.Batch, "zone = ? AND view = ?", []any{nameKey(r.Zone.Zone), r.Zone.View})
	if err != nil {
		return err
	}
	if !r.After && slices.ContainsFunc(changes, func(c Change) bool { return c.Key.Kind == KindZone && c.Op == OpDelete }) {
		if r.Scope == RestoreSet {
			return r.droppedSet()
		}
		return r.instant(r.Batch.before())
	}
	byName := map[dns.Name][]Change{}
	for _, c := range changes {
		switch {
		case r.Scope == RestoreSet && (c.Key.Kind != KindRRset || c.Key.Name != r.Name || c.Key.Type != r.Type):
			continue
		case c.Key.Kind == KindGenerateRule:
			if err := r.later(c.Key); err != nil {
				return err
			}
			if r.After {
				r.genTargets[c.Key] = c.Value
			} else {
				r.genTargets[c.Key] = c.Previous
			}
			continue
		case c.Key.Kind != KindRRset:
			r.leave(c.Key, ErrNotRestorable)
			continue
		}
		if err := r.later(c.Key); err != nil {
			return err
		}
		byName[c.Key.Name] = append(byName[c.Key.Name], c)
	}
	if len(byName) == 0 && len(r.genTargets) == 0 && len(r.out.NotRestored) == 0 {
		return fmt.Errorf("batch %s in %s: %w", r.Batch, r.Zone, ErrNotFound)
	}
	for name, changes := range byName {
		if r.After {
			for _, c := range changes {
				r.add(target{key: c.Key, value: c.Value})
			}
		} else if err := r.before(name, changes); err != nil {
			return err
		}
	}
	return nil
}

// droppedSet asks for one set as it was right before the batch that deleted the zone.
func (r *restorer) droppedSet() error {
	_, past, err := r.store.zoneAt(r.t, r.Zone, r.Batch.before(), &r.Name)
	if err != nil {
		return fmt.Errorf("at that instant: %w", err)
	}
	i := slices.IndexFunc(past, func(set pastSet) bool { return set.Key.Type == r.Type })
	if i < 0 {
		return fmt.Errorf("batch %s in %s: %w", r.Batch, r.Zone, ErrNotFound)
	}
	set := past[i]
	cur, err := r.load(set.Key)
	if err != nil {
		return err
	}
	if r.Batch.Less(cur.version) {
		r.out.Later = append(r.out.Later, LaterChange{Key: set.Key, Version: cur.version})
	}
	r.add(r.was(set))
	return nil
}

// later records whether a set changed after the batch.
func (r *restorer) later(k Key) error {
	set, err := r.load(k)
	if err != nil {
		return err
	}
	zone, err := r.load(r.Zone)
	if err != nil {
		return err
	}
	floor := zone.floor
	if r.Zone.View != "" {
		def, err := r.load(ZoneKey(r.Zone.Zone))
		if err != nil {
			return err
		}
		floor = newer(floor, def.floor)
	}
	if last := set.known(floor); r.Batch.Less(last) {
		r.out.Later = append(r.out.Later, LaterChange{Key: k, Version: last})
	}
	return nil
}

// before asks for what the changes of a batch at a name replaced.
func (r *restorer) before(name dns.Name, changes []Change) error {
	// The history does not say which sets were active. It only matters at a name with a CNAME.
	var past []pastSet
	sets, err := r.setsOf(changes[0].Key)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(changes, func(c Change) bool { return c.Key.Type == dns.TypeCNAME }) ||
		slices.ContainsFunc(sets, func(set setState) bool { return set.key.Type == dns.TypeCNAME }) {
		if _, past, err = r.store.zoneAt(r.t, r.Zone, r.Batch.before(), &name); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	back := map[bool]bool{} // whether a set comes back, by whether it is a CNAME
	for _, c := range changes {
		i := slices.IndexFunc(past, func(set pastSet) bool { return set.Key == c.Key && set.Version == c.PreviousVersion })
		switch {
		case i >= 0:
			r.add(r.was(past[i]))
		default:
			r.add(target{key: c.Key, value: c.Previous})
		}
		if !c.Previous.IsZero() && (i < 0 || past[i].wins) {
			back[c.Key.Type == dns.TypeCNAME] = true
		}
	}
	// The batch may have brought into use a set that it did not have, by deleting the ones that kept it out. It
	// gives its place again, unless somebody wrote it since.
	for _, set := range past {
		if set.wins || !back[set.Key.Type != dns.TypeCNAME] || slices.ContainsFunc(changes, func(c Change) bool { return c.Key == set.Key }) {
			continue
		}
		if slices.ContainsFunc(sets, func(now setState) bool { return now.active && now.key == set.Key && now.version == set.Version }) {
			r.add(r.was(set))
		}
	}
	return nil
}

// name returns the items that leave a name as the targets say. What they do not say stays as it is, and the
// edit is refused if it does not go with them.
func (r *restorer) name(name dns.Name, targets []target) (items []EditItem, err error) {
	at := Key{Kind: KindRRset, Zone: r.Zone.Zone, View: r.Zone.View, Name: name}
	sets, err := r.setsOf(at)
	if err != nil {
		return nil, err
	}
	var inactive []Key // that have to stay like that
	for _, t := range targets {
		i := slices.IndexFunc(sets, func(set setState) bool { return set.key == t.key })
		var base Version
		if i >= 0 {
			base = sets[i].version
		}
		if t.value.IsZero() {
			switch {
			case i < 0:
			case sets[i].active:
				items = append(items, EditItem{Key: t.key, Base: base})
				sets = slices.Delete(sets, i, i+1)
			default:
				inactive = append(inactive, t.key)
			}
			continue
		}
		if i >= 0 && sets[i].active {
			now, err := r.load(t.key)
			if err != nil {
				return nil, err
			}
			want, err := t.value.encode(t.key)
			if err != nil {
				return nil, err
			}
			wantMeta, err := t.value.encodeMeta(t.key)
			if err != nil {
				return nil, err
			}
			if bytes.Equal(want, now.value) && wantMeta == now.meta {
				continue
			}
		}
		items = append(items, EditItem{Key: t.key, Base: base, Value: t.value})
		if i < 0 {
			i, sets = len(sets), append(sets, setState{key: t.key})
		}
		sets[i].version = r.version
	}
	// A set that was not in use comes back when the ones that kept it so go away: then it goes too.
	for again := true; again; {
		again = false
		cname, others := newestOf(sets)
		for i, set := range sets {
			if slices.Contains(inactive, set.key) && wins(set.key, cname, others) {
				items = append(items, EditItem{Key: set.key, Base: set.version})
				sets = slices.Delete(sets, i, i+1)
				again = true
				break
			}
		}
	}
	return items, nil
}
