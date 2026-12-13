package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// ErrSequence: a server gave the same number, or versions out of order, to two batches. Its
// identity is in use twice, as after an old copy of its data folder is put back by hand.
var ErrSequence = errors.New("two batches of the same server do not agree; its identity may be in use twice")

// Result says what a batch changed in this server.
type Result struct {
	BatchInfo
	// Changed has the items whose value, existence or Item.Active changed. A zone or an account
	// stands for everything that belongs to it when it was created or deleted.
	Changed []Key
	// Rejected has the sets of the batch that this version of the program does not accept. They
	// are kept and go to the other servers, and are not used here; see Value.Rejected. The
	// operator should know.
	Rejected []ItemError
	// Warnings has what the batch left wrong in the zones that it concerns, without a reason to
	// refuse it. After Commit, the ones with Warning are new, and the others were there before
	// the edit, left by simultaneous edits of other servers: the user should repair them. After
	// Apply, all of them are new. Store.Problems has the rest.
	Warnings []ZoneProblem
	// Known: the batch had been received before, and nothing changed.
	Known bool
	// Ahead is how far the version of the batch is ahead of the local clock, when it is more
	// than 10 seconds: the clock of one of the servers is wrong. Otherwise it is zero.
	Ahead time.Duration
}

// Apply records a batch made by another server, whole or not at all. What remains after a group
// of batches depends neither on their order nor on how many times each one comes: for each item,
// the newest version stays, and what belongs to a zone or an account is void if older than its
// deletion. An item of the batch may so lose to a newer version already here.
//
// Nothing that this server has makes it refuse a valid batch. The errors are *InvalidError, for
// a batch that no version of the program makes; ErrSequence; and the ones of the database, as in
// Commit.
func (s *Store) Apply(ctx context.Context, b Batch) (Result, error) {
	changes, err := s.prepare(b, false)
	if err != nil {
		return Result{}, err
	}
	var result Result
	err = s.update(ctx, func(t *txn) error {
		var a *applier
		if result, a, err = s.applyBatch(t, b.BatchInfo, changes); err != nil || result.Known {
			return err
		}
		zones, problems, err := s.renew(a, changes)
		for _, p := range problems {
			if p.isNew {
				result.Warnings = append(result.Warnings, p.ZoneProblem)
			}
		}
		t.confirmed = func() { s.publish(zones, result.Changed) }
		return err
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

func (s *Store) applyBatch(t *txn, b BatchInfo, changes []preparedChange) (Result, *applier, error) {
	b.Time = b.Time.Truncate(time.Millisecond).UTC()
	result := Result{BatchInfo: b}
	if now := milliseconds(s.now()); b.Version.Time > now+aheadLimit {
		result.Ahead = time.Duration(b.Version.Time-now) * time.Millisecond //nolint:gosec // G115: at most maxVersionTime
	}
	state, err := readOrigin(t, b.Origin)
	if err != nil {
		return Result{}, nil, err
	}
	if result.Known, err = state.knows(t, b); err != nil || result.Known {
		return result, nil, err
	}
	a := newApplier(t, s.keys, b.Version)
	if err := a.apply(changes); err != nil {
		return Result{}, nil, err
	}
	if err := a.settle(); err != nil {
		return Result{}, nil, err
	}
	result.Changed, result.Rejected = a.changed, a.rejected
	return result, a, record(t, b, changes, state)
}

// originState is what was received from a server: every batch from 1 to have, and none above
// highest.
type originState struct{ have, highest uint64 }

func readOrigin(t *txn, server ServerID) (state originState, err error) {
	_, err = t.get("SELECT have, highest FROM origin WHERE server = ?", []any{server.bytes()}, &state.have, &state.highest)
	return state, err
}

// knows reports whether the batch is here, or was. When it was not, it checks that the versions
// of its server grow with the numbers of the batches.
func (o originState) knows(t *txn, b BatchInfo) (bool, error) {
	const around = `SELECT (SELECT version FROM batch WHERE origin = ?1 AND seq = ?2),
		(SELECT version FROM batch WHERE origin = ?1 AND seq < ?2 ORDER BY seq DESC LIMIT 1),
		(SELECT version FROM batch WHERE origin = ?1 AND seq > ?2 ORDER BY seq LIMIT 1)`
	var same, before, after []byte
	if _, err := t.get(around, []any{b.Origin.bytes(), int64(b.Seq)}, &same, &before, &after); err != nil { //nolint:gosec // G115: at most maxSequence
		return false, err
	}
	switch {
	case same != nil && versionOf(same) != b.Version,
		same == nil && before != nil && !versionOf(before).Less(b.Version),
		same == nil && after != nil && !b.Version.Less(versionOf(after)):
		return false, fmt.Errorf("batch %d of server %s: %w", b.Seq, b.Origin, ErrSequence)
	}
	return same != nil || b.Seq <= o.have, nil
}

// record stores a batch, moves the clock to its version and counts it as received.
func record(t *txn, b BatchInfo, changes []preparedChange, state originState) error {
	version := b.Version.bytes()
	_, _ = t.exec("INSERT INTO batch (version, origin, seq, author, source, time) VALUES (?, ?, ?, ?, ?, ?)",
		version, b.Origin.bytes(), int64(b.Seq), b.Author, string(b.Source), b.Time.UnixMilli()) //nolint:gosec // G115: at most maxSequence
	for _, c := range changes {
		args := append([]any{version, c.index, string(c.Op)}, c.Key.changeArgs()...)
		_, _ = t.exec(`INSERT INTO change (version, position, op, zone, view, name, type, kind, account, id,
			value, previous, previous_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			append(args, c.value, c.previous, c.PreviousVersion.bytes())...)
	}
	_, _ = t.exec("UPDATE clock SET last = max(last, ?)", version)

	state.highest = max(state.highest, b.Seq)
	for next := b.Seq == state.have+1; next; {
		state.have++
		var err error
		if next, err = t.get("SELECT 1 FROM batch WHERE origin = ? AND seq = ?",
			[]any{b.Origin.bytes(), int64(state.have + 1)}, new(int)); err != nil { //nolint:gosec // G115: at most maxSequence
			return err
		}
	}
	_, err := t.exec("INSERT INTO origin (server, have, highest) VALUES (?1, ?2, ?3) "+
		"ON CONFLICT (server) DO UPDATE SET have = ?2, highest = ?3",
		b.Origin.bytes(), int64(state.have), int64(state.highest)) //nolint:gosec // G115: at most maxSequence
	return err
}

// row is an item as it is in the database. One that is not there has the zero value.
type row struct {
	version        Version
	value, private []byte

	// Only for zones and accounts; see the table item.
	floor, created, newest Version
}

// exists reports whether the item itself exists. It is only visible if its owners exist too.
func (r *row) exists(k Key) bool {
	if kinds[k.Kind].owner {
		return !r.created.IsZero()
	}
	return r.value != nil
}

// known is the last version that says something of an item, given the one that its owners voided.
func (r *row) known(floor Version) Version {
	return newer(newer(r.version, floor), newer(r.floor, r.created))
}

// applier applies one batch to the items. It keeps the zones and accounts that the batch
// concerns in memory until settle.
type applier struct {
	t       *txn
	keys    *keyring
	version Version

	owners  map[Key]*row
	dirty   []Key            // the owners to write
	names   map[Key]struct{} // names with a set that changed: keys of sets without the type
	order   []Key            // the same, in order
	changed []Key
	// rejected has the sets that won and that this version of the program does not accept.
	rejected []ItemError
	seen     map[Key]struct{} // the ones in changed
	// voided has the zones and accounts that lost everything that was older than the batch.
	voided map[Key]struct{}
	// lost has the sets that were active, or were put by the batch, and are not after settle.
	lost []Key
}

func newApplier(t *txn, keys *keyring, version Version) *applier {
	return &applier{t: t, keys: keys, version: version,
		owners: map[Key]*row{}, names: map[Key]struct{}{}, seen: map[Key]struct{}{}, voided: map[Key]struct{}{}}
}

func (a *applier) change(k Key) {
	if _, ok := a.seen[k]; !ok {
		a.seen[k] = struct{}{}
		a.changed = append(a.changed, k)
	}
}

// load reads an item.
func (a *applier) load(k Key) (*row, error) {
	if r, ok := a.owners[k]; ok {
		return r, nil
	}
	r := &row{}
	if k.Kind == KindRRset {
		_, err := a.t.get("SELECT version, value FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ?",
			k.rrsetArgs(), &r.version, &r.value)
		return r, err
	}
	_, err := a.t.get("SELECT version, value, private, floor, created, newest FROM item "+
		"WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
		k.itemArgs(), &r.version, &r.value, &r.private, &r.floor, &r.created, &r.newest)
	if kinds[k.Kind].owner {
		a.owners[k] = r
	}
	return r, err
}

// ownersOf returns the version below which an item is void, and whether all that it belongs to
// exists.
func (a *applier) ownersOf(k Key) (floor Version, exist bool, err error) {
	exist = true
	for _, owner := range k.owners() {
		r, err := a.load(owner)
		if err != nil {
			return Version{}, false, err
		}
		floor = newer(floor, r.floor)
		exist = exist && r.exists(owner)
	}
	return floor, exist, nil
}

// apply makes the changes that win, the ones of zones and accounts first, because they say what
// is void. Item.Active is only right after settle.
func (a *applier) apply(changes []preparedChange) error {
	for _, owner := range []bool{true, false} {
		for _, c := range changes {
			if kinds[c.Key.Kind].owner != owner {
				continue
			}
			err := a.touchZone(c.Key)
			if err == nil && owner {
				err = a.applyOwner(c)
			} else if err == nil {
				err = a.applyItem(c)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// touchZone counts the batch for the serial of the zone, also when the change itself loses.
func (a *applier) touchZone(k Key) error {
	if !kinds[k.Kind].content {
		return nil
	}
	zone, err := a.load(k.zoneKey())
	if err == nil && zone.newest.Less(a.version) {
		zone.newest = a.version
		a.dirty = append(a.dirty, k.zoneKey())
	}
	return err
}

// applyOwner changes a zone or an account. What remains is a function of the whole group of
// changes of the item, in any order: floor is the newest deletion or OpRecreate; created is the
// newest creation, unless it is older than floor; the value is the newest one, with the same
// exception.
func (a *applier) applyOwner(c preparedChange) error {
	r, err := a.load(c.Key)
	if err != nil {
		return err
	}
	existed := r.exists(c.Key)
	if (c.Op == OpDelete || c.Op == OpRecreate) && r.floor.Less(a.version) {
		r.floor = a.version
		a.voided[c.Key] = struct{}{}
		if err := a.void(c.Key); err != nil {
			return err
		}
		if r.created.Less(r.floor) {
			r.created = Version{}
		}
		if r.version.Less(r.floor) {
			r.version, r.value, r.private = Version{}, nil, nil
		}
		a.change(c.Key)
	}
	if c.Op != OpDelete && !a.version.Less(r.floor) {
		if c.Op != OpPut {
			r.created = newer(r.created, a.version)
		}
		if r.version.Less(a.version) {
			r.version, r.value, r.private = a.version, c.value, a.seal(c)
			a.change(c.Key)
		}
	}
	if r.exists(c.Key) != existed {
		a.change(c.Key)
	}
	a.dirty = append(a.dirty, c.Key)
	return nil
}

// void deletes what belongs to a zone or an account and is older than its floor. It leaves
// nothing to do for the names of the sets that stay: each set that won over a voided one is
// newer than the floor, so it stays and still wins over the same ones.
func (a *applier) void(k Key) error {
	floor := a.version.bytes()
	if k.Kind == KindAccount {
		_, err := a.t.exec("DELETE FROM item WHERE account = ? AND account <> '' AND kind <> 'account' AND version < ?",
			k.Account, floor)
		return err
	}
	zone := nameKey(k.Zone)
	_, _ = a.t.exec("INSERT INTO dropped_rrset (zone, view, name, type, version, value, dropped) "+
		"SELECT zone, view, name, type, version, value, ?3 FROM rrset "+
		"WHERE zone = ?1 AND view = ?2 AND version < ?3 AND value IS NOT NULL", zone, k.View, floor)
	_, _ = a.t.exec("DELETE FROM rrset WHERE zone = ? AND view = ? AND version < ?", zone, k.View, floor)
	_, err := a.t.exec("DELETE FROM item WHERE kind IN ('dnssec-key', 'tsig-key', 'permission') "+
		"AND zone = ? AND view = ? AND version < ?", zone, k.View, floor)
	return err
}

func (a *applier) seal(c preparedChange) []byte {
	if len(c.Private) == 0 {
		return nil
	}
	return a.keys.seal(c.Key.privateRef(), c.Private)
}

// applyItem changes an item that is not a zone or an account.
func (a *applier) applyItem(c preparedChange) error {
	floor, _, err := a.ownersOf(c.Key)
	if err != nil || a.version.Less(floor) {
		return err
	}
	r, err := a.load(c.Key)
	if err != nil || !r.version.Less(a.version) {
		return err
	}
	a.change(c.Key)
	if c.Key.Kind != KindRRset {
		return a.write(c.Key, &row{version: a.version, value: c.value, private: a.seal(c)})
	}
	if c.Value.Rejected != nil {
		a.rejected = append(a.rejected, ItemError{Index: c.index, Key: c.Key, Field: fieldOf(c.Value.Rejected), Err: c.Value.Rejected})
	}
	name := c.Key
	name.Type = 0
	if _, ok := a.names[name]; !ok {
		a.names[name] = struct{}{}
		a.order = append(a.order, name)
	}
	// It counts as active until settle, which so finds whether it loses: see applier.lost.
	_, err = a.t.exec("INSERT INTO rrset (zone, view, name, type, version, value, active) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1) "+
		"ON CONFLICT (zone, view, name, type) DO UPDATE SET version = ?5, value = ?6, active = 1",
		append(c.Key.rrsetArgs(), a.version.bytes(), c.value)...)
	return err
}

func (a *applier) write(k Key, r *row) error {
	_, err := a.t.exec("INSERT INTO item (kind, zone, view, account, id, version, value, private, floor, created, newest) "+
		"VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) ON CONFLICT (kind, zone, view, account, id) "+
		"DO UPDATE SET version = ?6, value = ?7, private = ?8, floor = ?9, created = ?10, newest = ?11",
		append(k.itemArgs(), r.version.bytes(), r.value, r.private, r.floor.bytes(), r.created.bytes(), r.newest.bytes())...)
	return err
}

// settle writes the zones and accounts, and decides which sets of each name are active.
func (a *applier) settle() error {
	written := map[Key]struct{}{}
	for _, k := range a.dirty {
		if _, ok := written[k]; ok {
			continue
		}
		written[k] = struct{}{}
		if err := a.write(k, a.owners[k]); err != nil {
			return err
		}
	}
	for _, name := range a.order {
		if err := a.settleName(name); err != nil {
			return err
		}
	}
	return nil
}

// settleName decides which sets of a name are active. It counts also the ones that this version
// of the program does not accept, so that every server has the same ones.
func (a *applier) settleName(name Key) error {
	sets, err := a.setsOf(name)
	if err != nil {
		return err
	}
	cname, others := newestOf(sets)
	for _, set := range sets {
		active := wins(set.key, cname, others)
		if active == set.active {
			continue
		}
		if _, err := a.t.exec("UPDATE rrset SET active = ? WHERE zone = ? AND view = ? AND name = ? AND type = ?",
			append([]any{active}, set.key.rrsetArgs()...)...); err != nil {
			return err
		}
		a.change(set.key)
		if !active {
			a.lost = append(a.lost, set.key)
		}
	}
	return nil
}

// wins applies the rule of specs/008, "Quem vence", to a set, given the version of the CNAME of
// its name and the newest one of the other types: the CNAME is the active one only when it is
// newer than all the others. At the top of a zone, where no version accepts a CNAME, it never
// wins: it would take the SOA and the NS away.
func wins(k Key, cname, others Version) bool {
	isCNAME := k.Type == dns.TypeCNAME
	if k.Name == k.Zone {
		return !isCNAME
	}
	return cname.IsZero() || others.IsZero() || isCNAME == others.Less(cname)
}

// setState is a set that exists, as it is in the database.
type setState struct {
	key     Key
	version Version
	active  bool
}

// setsOf returns the sets of a name: a key of a set, whose type does not matter.
func (a *applier) setsOf(name Key) ([]setState, error) {
	var sets []setState
	args := name.rrsetArgs()
	err := a.t.each("SELECT type, version, active FROM rrset WHERE zone = ? AND view = ? AND name = ? AND value IS NOT NULL",
		args[:3], func(scan func(...any) error) error {
			set := setState{key: name}
			if err := scan(&set.key.Type, &set.version, &set.active); err != nil {
				return err
			}
			sets = append(sets, set)
			return nil
		})
	return sets, err
}

// newestOf returns the version of the CNAME and the newest one among the other types.
func newestOf(sets []setState) (cname, others Version) {
	for _, set := range sets {
		if set.key.Type == dns.TypeCNAME {
			cname = set.version
		} else {
			others = newer(others, set.version)
		}
	}
	return cname, others
}
