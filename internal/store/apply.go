package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// ErrSequence: a server gave the same number, or versions out of order, to two batches. Its
// identity is in use twice, as after an old copy of its data folder is put back by hand.
var ErrSequence = errors.New("two batches of the same server do not agree; its identity may be in use twice")

// ErrIdentity: another server has a batch with the identity of this one that this one did not make.
// Two servers have the same identity, or the data folder of this one is an old copy put back by
// hand. Nothing is mixed, and the edits made here go on; but the other servers may refuse them with
// ErrSequence until this server starts again without data, with a new identity, and gets a copy from them.
var ErrIdentity = errors.New("another server has batches with the identity of this one; its identity is in use twice, " +
	"or its data folder is an old copy")

// ErrDuplicateServerID: a received batch carries this server's identity with a sequence or version
// that this server did not create (specs/008). It wraps ErrIdentity.
var ErrDuplicateServerID = fmt.Errorf("duplicate server identity or restored old copy: %w", ErrIdentity)

// ErrTooFarAhead: the batch is right, but its version is more than 24 hours ahead of the clock of
// this server. It is not applied for now, and changes nothing: the caller tells the operator and
// tries again later. The next ones of the same server are after it, and wait too; the ones of other
// servers do not. The clock of one of the two servers is wrong.
var ErrTooFarAhead = errors.New("the batch is more than 24 hours ahead of the clock of this server, and has to wait")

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
	// Undone has the zones and accounts that had been created, or created again, and that the batch
	// voided although its origin did not know of it: what was made in them here is gone. The user
	// should know, and may restore it from the history. It only has what was here when the batch
	// came: a creation that comes after what voids it is only in the history, as overridden.
	Undone []Undone
	// Crowded has the items with more simultaneous changes than the store keeps in reserve, which
	// no group of servers that work well makes: see maxReserve. The batch was recorded all the same.
	// The operator should know: some server of the group has a defect.
	Crowded []Key
	// NotSigned has the zones that the batch changed and that the Signer did not sign. After Apply, and
	// after an edit of a zone that was like that already, the batch is recorded and the answers go on with
	// what the zone had before: see Store.NotSigned. The operator must know.
	NotSigned []NotSigned
	// Changes is what Commit and Restore did, or what Preview and PreviewRestore would do, in the order of
	// the items. It is nil after Apply. As in the history, no change has its private part.
	Changes []Change
	// Problems, only of Preview and PreviewRestore, has what the edit would be refused for; Index is the
	// position in the list of items, which is the one in Changes. When there are none, it would be
	// accepted as things are now.
	Problems []*ItemError
	// Known: the batch had been received before. It changes nothing, unless it brings a private part
	// that had been left out; see Change.PrivateOmitted. Changed has the items that were waiting for it.
	Known bool
	// Ahead is how far the version of the batch is ahead of the local clock, when it is more
	// than 10 seconds: the clock of one of the servers is wrong. Otherwise it is zero.
	Ahead time.Duration
}

// Undone is the creation of a zone or an account that lost to a deletion, or to a newer creation, whose
// origin did not know of it.
type Undone struct {
	Key Key
	// Created is the version of the creation, and of the batch that made it.
	Created Version
	// By is what voided it: OpDelete, or OpRecreate for the newest of two simultaneous creations.
	By Op
}

// Apply records a batch made by another server, whole or not at all. What remains after a group
// of batches depends neither on their order nor on how many times each one comes: for each item,
// the newest version stays, among the ones made on a zone and an account that were not deleted
// nor created again since: see Change.Created. An item of the batch may so lose to a newer version
// already here.
//
// Nothing that this server has makes it refuse a valid batch, not even a zone that could not be signed:
// see Result.NotSigned. The errors are *InvalidError, for
// a batch that no version of the program makes; ErrTooFarAhead, for one that has to wait;
// ErrSequence and ErrDuplicateServerID (which wraps ErrIdentity); and the ones of the database, as in Commit.
// After any of them, nothing changed, as in Commit.
func (s *Store) Apply(ctx context.Context, b Batch) (Result, error) {
	results, err := s.ApplyBatches(ctx, []Batch{b})
	if err != nil {
		return Result{}, err
	}
	return results[0], nil
}

// ApplyBatches records a sequence of batches made by other servers in a single database transaction,
// rebuilding, signing and publishing the affected zones once at the end. Either all batches are
// recorded or none: any error rolls back the entire transaction.
//
// Each batch preserves the exact semantics of Apply: versions, CNAME conflict rules, Ahead /
// ErrTooFarAhead, PrivateOmitted and filling missing private parts, ignoring already-known batches,
// ErrSequence, and ErrDuplicateServerID (specs/008).
func (s *Store) ApplyBatches(ctx context.Context, batches []Batch) ([]Result, error) {
	if len(batches) == 0 {
		return nil, nil
	}
	prepared := make([][]preparedChange, len(batches))
	for i, b := range batches {
		changes, err := s.prepare(b, false)
		if err != nil {
			if len(batches) == 1 {
				return nil, err
			}
			return nil, fmt.Errorf("batch %d: %w", i, err)
		}
		prepared[i] = changes
	}
	results := make([]Result, len(batches))
	err := s.update(ctx, func(t *txn) error {
		combined := s.newApplier(t, Version{})
		var allChanges []preparedChange
		lastZoneBatch := map[Key]int{}
		lastGroupBatch := map[string]int{}
		anyEffective := false
		for i, b := range batches {
			res, a, err := s.applyBatch(t, b.BatchInfo, prepared[i])
			if err != nil {
				return err
			}
			results[i] = res
			if res.Known && len(res.Changed) == 0 {
				continue
			}
			anyEffective = true
			combined.version = newer(combined.version, b.Version)
			for _, k := range a.changed {
				combined.change(k)
			}
			for k := range a.voided {
				combined.voided[k] = struct{}{}
			}
			for z := range a.defaultCertDirty {
				combined.markDefaultCertDirty(z)
			}
			for _, c := range prepared[i] {
				if kinds[c.Key.Kind].content {
					lastZoneBatch[c.Key.zoneKey()] = i
				} else if kinds[c.Key.Kind].groupContent {
					lastGroupBatch[c.Key.ID] = i
				}
			}
			allChanges = append(allChanges, prepared[i]...)
		}
		if !anyEffective {
			return nil
		}
		next, problems, err := s.renew(combined, allChanges)
		if err != nil {
			return err
		}
		batchIdxForZone := func(zk Key) int {
			if idx, ok := lastZoneBatch[zk]; ok {
				return idx
			}
			if zk.View != "" {
				if idx, ok := lastZoneBatch[ZoneKey(zk.Zone)]; ok {
					return idx
				}
			}
			if c := next.zones[zk]; c != nil {
				for _, g := range c.recordGroups {
					if idx, ok := lastGroupBatch[g]; ok {
						return idx
					}
				}
			}
			if zk.View != "" {
				if def := next.zones[ZoneKey(zk.Zone)]; def != nil {
					for _, g := range def.recordGroups {
						if idx, ok := lastGroupBatch[g]; ok {
							return idx
						}
					}
				}
			}
			return 0
		}
		for _, p := range problems {
			if p.isNew {
				idx := batchIdxForZone(p.Zone)
				results[idx].Warnings = append(results[idx].Warnings, p.ZoneProblem)
			}
		}
		notSigned, err := s.sign(ctx, next, false)
		if err != nil {
			return err
		}
		for _, ns := range notSigned {
			idx := batchIdxForZone(ns.Zone)
			results[idx].NotSigned = append(results[idx].NotSigned, ns)
		}
		published := next.publishedKeys(combined.changed)
		nextCertSummaries, certSummariesChanged, err := s.nextDefaultZoneCertSummaries(t, combined.defaultCertDirty)
		if err != nil {
			return err
		}
		t.confirmed = func() {
			if certSummariesChanged {
				s.storeDefaultZoneCertSummaries(nextCertSummaries)
			}
			s.publish(next.copies(), published)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

func (s *Store) applyBatch(t *txn, b BatchInfo, changes []preparedChange) (Result, *applier, error) {
	b.Time = b.Time.Truncate(time.Millisecond).UTC()
	now := s.now()
	result := Result{BatchInfo: b, Ahead: ahead(b.Version, now)}
	state, err := readOrigin(t, b.Origin)
	if err != nil {
		return Result{}, nil, err
	}
	result.Known, err = state.knows(t, b)
	if b.Origin == s.ServerID() && (errors.Is(err, ErrSequence) || err == nil && !result.Known) {
		return Result{}, nil, fmt.Errorf("batch %d of server %s: %w", b.Seq, b.Origin, ErrDuplicateServerID)
	}
	if err != nil {
		return Result{}, nil, err
	}
	a := s.newApplier(t, b.Version)
	if result.Known {
		err = a.fill(changes)
		result.Changed = a.changed
		return result, a, err
	}
	if b.Version.Time > milliseconds(now)+maxAhead {
		return Result{}, nil, fmt.Errorf("batch %d of server %s, %s ahead: %w", b.Seq, b.Origin, result.Ahead, ErrTooFarAhead)
	}
	if err := a.apply(changes); err != nil {
		return Result{}, nil, err
	}
	if err := a.settle(); err != nil {
		return Result{}, nil, err
	}
	result.Changed, result.Rejected, result.Undone, result.Crowded = a.changed, a.rejected, a.undone, a.crowded
	return result, a, a.record(b, changes, state)
}

// ahead returns Result.Ahead.
func ahead(v Version, now time.Time) time.Duration {
	if now := milliseconds(now); v.Time > now+aheadLimit {
		return time.Duration(v.Time-now) * time.Millisecond //nolint:gosec // G115: at most maxVersionTime
	}
	return 0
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

// record stores the batch that was applied, moves the clock to its version and counts it as received.
func (a *applier) record(b BatchInfo, changes []preparedChange, state originState) error {
	t := a.t
	version := b.Version.bytes()
	_, _ = t.exec("INSERT INTO batch (version, origin, seq, author, source, time) VALUES (?, ?, ?, ?, ?, ?)",
		version, b.Origin.bytes(), int64(b.Seq), b.Author, string(b.Source), b.Time.UnixMilli()) //nolint:gosec // G115: at most maxSequence
	for _, c := range changes {
		args := append([]any{version, c.index, string(c.Op)}, c.Key.changeArgs()...)
		switch {
		case a.hasRecordGroups:
			_, _ = t.exec(`INSERT INTO change (version, position, op, zone, view, name, type, kind, account, id,
				value, meta, previous, previous_meta, previous_version, zone_created, account_created, group_created, private, seen)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				append(args, c.value, c.meta, c.previous, c.previousMeta, c.PreviousVersion.bytes(),
					c.Created.Zone.bytes(), c.Created.Account.bytes(), c.Created.Group.bytes(),
					len(c.Private) > 0 || c.PrivateOmitted, c.Seen.bytes())...)
		case a.hasRRsetMeta:
			_, _ = t.exec(`INSERT INTO change (version, position, op, zone, view, name, type, kind, account, id,
				value, meta, previous, previous_meta, previous_version, zone_created, account_created, private, seen)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				append(args, c.value, c.meta, c.previous, c.previousMeta, c.PreviousVersion.bytes(), c.Created.Zone.bytes(), c.Created.Account.bytes(),
					len(c.Private) > 0 || c.PrivateOmitted, c.Seen.bytes())...)
		default:
			_, _ = t.exec(`INSERT INTO change (version, position, op, zone, view, name, type, kind, account, id,
				value, previous, previous_version, zone_created, account_created, private, seen)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				append(args, c.value, c.previous, c.PreviousVersion.bytes(), c.Created.Zone.bytes(), c.Created.Account.bytes(),
					len(c.Private) > 0 || c.PrivateOmitted, c.Seen.bytes())...)
		}
	}
	for _, d := range a.displaced {
		_, _ = t.exec("UPDATE change SET displaced = 1"+ofItem+" AND version = ?8", append(d.key.changeArgs(), d.version.bytes())...)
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

// content is what a change left in an item. The zero value is the one of an item that no change
// that is here left.
type content struct {
	version        Version
	on             Creations // see Change.Created
	value, private []byte
	meta           string
	missing        bool // it has a private part that did not arrive
}

// row is an item as it is in the database. One that is not there has the zero value.
type row struct {
	content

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
	// voided has the zones and accounts that lost what was made under a creation before the batch.
	voided map[Key]struct{}
	// defaultCertDirty has lower-case default zones whose KindZoneCertificate(id="default")
	// visibility or value may have changed in this batch. Lazily allocated so common DNS writes
	// incur zero allocations.
	defaultCertDirty map[dns.Name]struct{}
	// lost has the sets that were active, or were put by the batch, and are not after settle.
	lost []Key
	// undone and crowded are the ones of Result.
	undone  []Undone
	crowded []Key
	// displaced has the changes that left the reserve for lack of room, for record to mark them: one of
	// them may be of the batch itself.
	displaced []displaced
	// noReserve: the table reserve is known to be empty, as it almost always is.
	noReserve, reserveRead bool
	maxReserve             int
	hasRRsetMeta           bool
	hasRecordGroups        bool
}

type displaced struct {
	key     Key
	version Version
}

func (s *Store) newApplier(t *txn, version Version) *applier {
	return &applier{t: t, keys: s.txnKeys(t), version: version, maxReserve: s.maxReserve,
		hasRRsetMeta: s.hasRRsetMeta, hasRecordGroups: s.hasRecordGroups,
		owners: map[Key]*row{}, names: map[Key]struct{}{}, seen: map[Key]struct{}{}, voided: map[Key]struct{}{}}
}

func (a *applier) change(k Key) {
	if _, ok := a.seen[k]; !ok {
		a.seen[k] = struct{}{}
		a.changed = append(a.changed, k)
	}
}

func (a *applier) markDefaultCertDirty(zone dns.Name) {
	if zone.IsRoot() {
		return
	}
	if a.defaultCertDirty == nil {
		a.defaultCertDirty = map[dns.Name]struct{}{}
	}
	a.defaultCertDirty[zone.Lower()] = struct{}{}
}

// load reads an item.
func (a *applier) load(k Key) (*row, error) {
	if r, ok := a.owners[k]; ok {
		return r, nil
	}
	r := &row{}
	if k.Kind == KindRRset {
		if a.hasRRsetMeta {
			_, err := a.t.get("SELECT version, value, meta, zone_created FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ?",
				k.rrsetArgs(), &r.version, &r.value, &r.meta, &r.on.Zone)
			return r, err
		}
		_, err := a.t.get("SELECT version, value, zone_created FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ?",
			k.rrsetArgs(), &r.version, &r.value, &r.on.Zone)
		return r, err
	}
	if k.Kind == KindGroupRRset {
		if !a.hasRecordGroups {
			return r, nil
		}
		_, err := a.t.get("SELECT version, value, group_created FROM group_rrset WHERE id = ? AND name = ? AND type = ?",
			k.groupRRsetArgs(), &r.version, &r.value, &r.on.Group)
		return r, err
	}
	_, err := a.t.get("SELECT version, value, private, private_missing, zone_created, account_created, floor, created, newest FROM item "+
		"WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
		k.itemArgs(), &r.version, &r.value, &r.private, &r.missing, &r.on.Zone, &r.on.Account, &r.floor, &r.created, &r.newest)
	if kinds[k.Kind].group {
		// Group-scoped items in table item (KindRecordGroup, KindGroupPermission) have no zone lineage;
		// their group_created lineage is stored in item.zone_created.
		r.on.Group, r.on.Zone = r.on.Zone, Version{}
	}
	if kinds[k.Kind].owner {
		a.owners[k] = r
	}
	return r, err
}

// loadVersion reads whether an item exists, its current version, and the stored byte length of its value,
// without loading the value or private blobs from the database.
func (a *applier) loadVersion(k Key) (version Version, exists bool, size int, err error) {
	if kinds[k.Kind].owner {
		r, err := a.load(k)
		if err != nil {
			return Version{}, false, 0, err
		}
		return r.version, r.exists(k), len(r.value), nil
	}
	var length sql.NullInt64
	var metaLen int
	switch k.Kind {
	case KindRRset:
		if a.hasRRsetMeta {
			_, err = a.t.get("SELECT version, length(value), length(meta) FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ?",
				k.rrsetArgs(), &version, &length, &metaLen)
		} else {
			_, err = a.t.get("SELECT version, length(value) FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = ?",
				k.rrsetArgs(), &version, &length)
		}
	case KindGroupRRset:
		if a.hasRecordGroups {
			_, err = a.t.get("SELECT version, length(value) FROM group_rrset WHERE id = ? AND name = ? AND type = ?",
				k.groupRRsetArgs(), &version, &length)
		}
	default:
		_, err = a.t.get("SELECT version, length(value) FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
			k.itemArgs(), &version, &length)
	}
	if err != nil || !length.Valid {
		return Version{}, false, 0, err
	}
	return version, true, int(length.Int64) + metaLen, nil
}

// ownersOf returns the floors of what an item belongs to, and whether all of it exists.
// For items belonging to a named view, the effective zone floor is max(view.floor, defaultZone.floor).
func (a *applier) ownersOf(k Key) (floor Creations, exist bool, err error) {
	exist = true
	for _, owner := range k.owners() {
		r, err := a.load(owner)
		if err != nil {
			return Creations{}, false, err
		}
		switch owner.Kind {
		case KindZone:
			floor.Zone = r.floor
			if owner.View != "" {
				def, err := a.load(ZoneKey(owner.Zone))
				if err != nil {
					return Creations{}, false, err
				}
				floor.Zone = newer(floor.Zone, def.floor)
			}
		case KindAccount:
			floor.Account = r.floor
		case KindRecordGroup:
			floor.Group = r.floor
		}
		exist = exist && r.exists(owner)
	}
	return floor, exist, nil
}

// effectiveOwnFloor returns what voids changes to an owner item k itself.
// For a named view, it combines the view's own floor with its default zone's floor.
func (a *applier) effectiveOwnFloor(k Key, r *row) (Creations, error) {
	floor := r.ownFloor(k)
	if k.Kind == KindZone && k.View != "" {
		def, err := a.load(ZoneKey(k.Zone))
		if err != nil {
			return Creations{}, err
		}
		floor.Zone = newer(floor.Zone, def.floor)
	}
	return floor, nil
}

// viewActive reports whether a named view currently exists under an existing
// default zone and was not created before the default zone's last deletion/recreation.
func (a *applier) viewActive(viewKey Key) (bool, error) {
	defKey := ZoneKey(viewKey.Zone)
	def, err := a.load(defKey)
	if err != nil || !def.exists(defKey) {
		return false, err
	}
	vr, err := a.load(viewKey)
	if err != nil || !vr.exists(viewKey) {
		return false, err
	}
	return !vr.created.Less(def.floor), nil
}

// apply makes the changes that win, the ones of zones and accounts first (default zones and
// accounts before named views), because they say what is void. Item.Active is only right after settle.
func (a *applier) apply(changes []preparedChange) error {
	for pass := range 3 {
		for _, c := range changes {
			isOwner := kinds[c.Key.Kind].owner
			switch pass {
			case 0:
				if !isOwner || c.Key.View != "" {
					continue
				}
			case 1:
				if !isOwner || c.Key.View == "" {
					continue
				}
			default:
				if isOwner {
					continue
				}
			}
			err := a.touchZone(c.Key)
			if err == nil {
				err = a.touchGroup(c.Key)
			}
			if err == nil && isOwner {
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

// touchGroup counts the batch for the newest version of the record group, also when the change itself loses.
func (a *applier) touchGroup(k Key) error {
	if !kinds[k.Kind].groupContent {
		return nil
	}
	grp, err := a.load(k.groupKey())
	if err == nil && grp.newest.Less(a.version) {
		grp.newest = a.version
		a.dirty = append(a.dirty, k.groupKey())
	}
	return err
}

// applyOwner changes a zone, account, or record group. What remains is a function of the whole group of
// changes of the item, in any order: floor is the newest deletion or OpRecreate; created is the
// newest creation, unless it is older than floor; the value is the newest one that is not void.
func (a *applier) applyOwner(c preparedChange) error {
	r, err := a.load(c.Key)
	if err != nil {
		return err
	}
	ownFloor, err := a.effectiveOwnFloor(c.Key, r)
	if err != nil {
		return err
	}
	existed := r.exists(c.Key)
	if (c.Op == OpDelete || c.Op == OpRecreate) && r.floor.Less(a.version) {
		if r.created.Less(a.version) && c.knew().Less(r.created) {
			a.undone = append(a.undone, Undone{Key: c.Key, Created: r.created, By: c.Op})
		}
		r.floor = a.version
		var effectiveFloor Version
		switch c.Key.Kind {
		case KindZone:
			ownFloor.Zone = newer(ownFloor.Zone, r.floor)
			effectiveFloor = ownFloor.Zone
		case KindRecordGroup:
			ownFloor.Group = r.floor
			effectiveFloor = ownFloor.Group
		default:
			ownFloor.Account = r.floor
			effectiveFloor = ownFloor.Account
		}
		a.voided[c.Key] = struct{}{}
		if c.Key.Kind == KindZone && c.Key.View == "" {
			a.markDefaultCertDirty(c.Key.Zone)
		}
		if err := a.void(c.Key); err != nil {
			return err
		}
		if r.created.Less(effectiveFloor) {
			r.created = Version{}
		}
		if r.on.void(ownFloor) {
			if r.content, err = a.takeReserve(c.Key); err != nil {
				return err
			}
		}
		a.change(c.Key)
	}
	if c.Op != OpDelete && !c.Created.void(ownFloor) {
		if c.Op.creates() {
			r.created = newer(r.created, a.version)
		}
		won, err := a.offer(c, r)
		if err != nil {
			return err
		}
		if won {
			a.change(c.Key)
		}
	}
	if r.exists(c.Key) != existed {
		a.change(c.Key)
		if c.Key.Kind == KindZone && c.Key.View == "" {
			a.markDefaultCertDirty(c.Key.Zone)
		}
	}
	a.dirty = append(a.dirty, c.Key)
	return nil
}

// ownFloor returns what voids the changes of a zone, account, or record group itself.
func (r *row) ownFloor(k Key) Creations {
	switch k.Kind {
	case KindZone:
		return Creations{Zone: r.floor}
	case KindRecordGroup:
		return Creations{Group: r.floor}
	default:
		return Creations{Account: r.floor}
	}
}

// maxReserve is how many changes of one item are kept in reserve, at most. Servers that work well
// never need more than one for each server that made changes in the item: what a server knows of the
// creations of a zone and of an account only goes forward, so that its last change of the item is both
// newer than its others and made under creations as new as theirs, and takes their place. The limit is
// so one of servers that worked apart, and it is fifty times the group of specs/000. It bounds what each
// change costs, and the space taken, when a server has a defect.
//
// Beyond it, the oldest ones leave the reserve, with a mark in their batches, and come back from there
// once there is room: so the result still does not depend on the order, as long as the batches are kept.
const maxReserve = 256

// offer puts a change that is not void in the place of the content of its item, if it is newer. The
// older one of the two goes to the reserve if a deletion that did not arrive yet may void the newer
// one and not the older one. The reserve so has, of each item, what may still take its place: for
// any two changes of it, the older one was made under a newer creation. This, and not only the
// newest one, makes the result the same for every order.
func (a *applier) offer(c preparedChange, r *row) (won bool, err error) {
	if a.version.Less(r.version) && c.Created.within(r.on) {
		return false, nil
	}
	empty, err := a.reserveEmpty()
	if err != nil {
		return false, err
	}
	before, after := 0, 0 // how many are in reserve
	if !empty {
		const older = "version < ?8 AND zone_created <= ?9 AND account_created <= ?10 AND group_created <= ?11"
		const newerFilter = "version > ?8 AND zone_created >= ?9 AND account_created >= ?10 AND group_created >= ?11"
		args := append(c.Key.changeArgs(), a.version.bytes(), c.Created.Zone.bytes(), c.Created.Account.bytes(), c.Created.Group.bytes())
		var replaced, newerOnes int
		if _, err := a.t.get("SELECT count(*), count(*) FILTER (WHERE "+older+"), "+
			"count(*) FILTER (WHERE "+newerFilter+")"+fromReserve,
			args, &before, &replaced, &newerOnes); err != nil || newerOnes > 0 {
			return false, err
		}
		if replaced > 0 {
			if _, err := a.t.exec("DELETE"+fromReserve+" AND "+older, args...); err != nil {
				return false, err
			}
		}
		after = before - replaced
	}
	offered := content{version: a.version, on: c.Created, value: c.value, meta: c.meta, missing: c.PrivateOmitted}
	if len(c.Private) > 0 {
		offered.private = a.keys.seal(c.Key.privateRef(), c.Private)
	}
	won = r.version.Less(a.version)
	kept := offered
	if won {
		kept, r.content = r.content, offered
	}
	if !won || !kept.version.IsZero() && !kept.on.within(c.Created) {
		if err := a.keepReserve(c.Key, kept); err != nil {
			return false, err
		}
		after++
	}
	switch {
	case after > a.maxReserve:
		oldest := displaced{key: c.Key}
		if _, err := a.t.get("SELECT min(version)"+fromReserve, c.Key.changeArgs(), &oldest.version); err != nil {
			return false, err
		}
		a.crowded, a.displaced = append(a.crowded, c.Key), append(a.displaced, oldest)
		_, err = a.t.exec("DELETE"+fromReserve+" AND version = ?8", append(c.Key.changeArgs(), oldest.version.bytes())...)
	case before >= a.maxReserve && after < a.maxReserve:
		err = a.refill(c.Key, r)
	}
	return won, err
}

const (
	// ofItem takes Key.changeArgs.
	ofItem      = " WHERE zone = ?1 AND view = ?2 AND name = ?3 AND type = ?4 AND kind = ?5 AND account = ?6 AND id = ?7"
	fromReserve = " FROM reserve" + ofItem
	fromChange  = " FROM change" + ofItem

	contentColumns             = "version, value, private, private_missing, zone_created, account_created"
	reserveContentColumns      = "version, value, meta, private, private_missing, zone_created, account_created"
	reserveGroupContentColumns = "version, value, meta, private, private_missing, zone_created, account_created, group_created"
)

// reserveEmpty reports whether there is no reserve at all.
func (a *applier) reserveEmpty() (bool, error) {
	if !a.reserveRead {
		found, err := a.t.get("SELECT 1 FROM reserve LIMIT 1", nil, new(int))
		if err != nil {
			return false, err
		}
		a.reserveRead, a.noReserve = true, !found
	}
	return a.noReserve, nil
}

func (a *applier) keepReserve(k Key, c content) error {
	a.reserveRead, a.noReserve = true, false
	_, err := a.t.exec("INSERT INTO reserve (zone, view, name, type, kind, account, id, "+reserveGroupContentColumns+") "+
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		append(k.changeArgs(), c.version.bytes(), c.value, c.meta, c.private, c.missing,
			c.on.Zone.bytes(), c.on.Account.bytes(), c.on.Group.bytes())...)
	return err
}

// takeReserve takes the newest of the reserve of an item, or the zero value if there is none.
func (a *applier) takeReserve(k Key) (c content, err error) {
	if empty, err := a.reserveEmpty(); err != nil || empty {
		return content{}, err
	}
	found, err := a.t.get("SELECT "+reserveGroupContentColumns+fromReserve+" ORDER BY version DESC LIMIT 1", k.changeArgs(),
		&c.version, &c.value, &c.meta, &c.private, &c.missing, &c.on.Zone, &c.on.Account, &c.on.Group)
	if err != nil || !found {
		return content{}, err
	}
	_, err = a.t.exec("DELETE"+fromReserve+" AND version = ?8", append(k.changeArgs(), c.version.bytes())...)
	return c, err
}

// refill brings back to the reserve of an item, which was full and no longer is, what had not fit it:
// the newest ones of the changes marked in the batches that may still take its place. All of them are
// older than the ones that stayed. The private parts are gone, and have to come again. r is the item.
//
// A change that is not here and has no mark is void, or a newer one that is here, or has a mark, was made
// under creations as new as its own: it never takes the place of the item again. The same is true of the
// marked ones that do not come back. So the marks of all the changes read go away, and each one is read
// once for each time that it leaves the reserve: the cost does not grow with the history of the item.
func (a *applier) refill(k Key, r *row) error {
	var floor Creations
	var err error
	if kinds[k.Kind].owner {
		if floor, err = a.effectiveOwnFloor(k, r); err != nil {
			return err
		}
	} else if floor, _, err = a.ownersOf(k); err != nil {
		return err
	}
	var there []Creations // of the content and of the reserve
	if !r.version.IsZero() && !r.on.void(floor) {
		there = append(there, r.on)
	}
	if err = a.t.each("SELECT zone_created, account_created, group_created"+fromReserve, k.changeArgs(), func(scan func(...any) error) error {
		var on Creations
		err := scan(&on.Zone, &on.Account, &on.Group)
		there = append(there, on)
		return err
	}); err != nil {
		return err
	}
	var last Version // read
	var back []Version
	err = a.t.each("SELECT version, zone_created, account_created, group_created FROM change INDEXED BY change_displaced"+ofItem+
		" AND displaced = 1 ORDER BY version DESC", k.changeArgs(), func(scan func(...any) error) error {
		if len(there) > a.maxReserve {
			return errStop
		}
		var on Creations
		err := scan(&last, &on.Zone, &on.Account, &on.Group)
		if err == nil && !on.void(floor) && !slices.ContainsFunc(there, on.within) {
			there, back = append(there, on), append(back, last)
		}
		return err
	})
	if err != nil && !errors.Is(err, errStop) {
		return err
	}
	if last.IsZero() {
		return nil
	}
	for _, version := range back {
		if _, err := a.t.exec("INSERT INTO reserve (zone, view, name, type, kind, account, id, "+reserveGroupContentColumns+") "+
			"SELECT zone, view, name, type, kind, account, id, version, value, meta, NULL, private, zone_created, account_created, group_created"+
			fromChange+" AND version = ?8", append(k.changeArgs(), version.bytes())...); err != nil {
			return err
		}
	}
	_, err = a.t.exec("UPDATE change INDEXED BY change_displaced SET displaced = 0"+ofItem+" AND displaced = 1 AND version >= ?8",
		append(k.changeArgs(), last.bytes())...)
	return err
}

// void deletes what was made under a creation of a zone or an account before its new floor, the
// version of the batch, and puts in its place what the reserve has.
// When voiding a default zone (KindZone with View == ""), all named views of that zone and their
// RRsets/reserves under the new floor are also voided while preserving anything created at or above floor.
func (a *applier) void(k Key) error {
	floor := a.version.bytes()
	scope, args := "account = ?", []any{k.Account} // of the reserve
	switch k.Kind {
	case KindZone:
		if k.View == "" {
			scope, args = "kind IN ('zone', 'rrset', 'dnssec-key', 'dnssec', 'tsig-key', 'permission', 'scoped-permission', 'generate-rule', 'managed-key', 'managed-key-version', 'zone-cert', 'zone-cert-version') AND zone = ?", []any{nameKey(k.Zone)}
		} else {
			scope, args = "kind IN ('zone', 'rrset', 'dnssec-key', 'dnssec', 'tsig-key', 'permission', 'scoped-permission', 'generate-rule', 'managed-key', 'managed-key-version', 'zone-cert', 'zone-cert-version') AND zone = ? AND view = ?", []any{nameKey(k.Zone), k.View}
		}
	case KindRecordGroup:
		scope, args = "kind IN ('record-group', 'group-rrset', 'group-permission') AND id = ?", []any{k.ID}
	}
	full, err := a.reserved(scope, args, a.maxReserve)
	if err != nil {
		return err
	}
	switch {
	case k.Kind == KindAccount:
		_, _ = a.t.exec("DELETE FROM reserve WHERE "+scope+" AND account_created < ?", k.Account, floor)
		if _, err := a.t.exec("DELETE FROM item WHERE account = ? AND account <> '' AND kind <> 'account' AND account_created < ?",
			k.Account, floor); err != nil {
			return err
		}
	case k.Kind == KindRecordGroup:
		if a.hasRecordGroups {
			for _, from := range []string{"group_rrset WHERE", "reserve WHERE kind = 'group-rrset' AND"} {
				if _, err := a.t.exec("INSERT OR IGNORE INTO dropped_group_rrset (id, name, type, version, value, group_created, dropped) "+
					"SELECT id, name, type, version, value, group_created, ?2 FROM "+from+
					" id = ?1 AND group_created < ?2 AND version < ?2 AND value IS NOT NULL", k.ID, floor); err != nil {
					return err
				}
			}
			if _, err := a.t.exec("DELETE FROM reserve WHERE "+scope+" AND group_created < ?", k.ID, floor); err != nil {
				return err
			}
			if _, err := a.t.exec("DELETE FROM group_rrset WHERE id = ? AND group_created < ?", k.ID, floor); err != nil {
				return err
			}
			// KindGroupPermission stores its group_created lineage in item.zone_created.
			if _, err := a.t.exec("DELETE FROM item WHERE kind = 'group-permission' AND id = ? AND zone_created < ?", k.ID, floor); err != nil {
				return err
			}
			err := a.t.each("SELECT DISTINCT name FROM group_rrset WHERE id = ? AND active = 0", []any{k.ID},
				func(scan func(...any) error) error {
					set := Key{Kind: KindGroupRRset, ID: k.ID}
					err := scan(nameColumn{&set.Name})
					a.touchName(set)
					return err
				})
			if err != nil {
				return err
			}
		}
	case k.View == "":
		zone := args[0]
		// A set newer than the deletion was never in the zone: it is only in its batch.
		for _, from := range []string{"rrset WHERE", "reserve WHERE kind = 'rrset' AND"} {
			if a.hasRRsetMeta {
				_, _ = a.t.exec("INSERT OR IGNORE INTO dropped_rrset (zone, view, name, type, version, value, meta, zone_created, dropped) "+
					"SELECT zone, view, name, type, version, value, meta, zone_created, ?2 FROM "+from+
					" zone = ?1 AND zone_created < ?2 AND version < ?2 AND value IS NOT NULL", zone, floor)
			} else {
				_, _ = a.t.exec("INSERT OR IGNORE INTO dropped_rrset (zone, view, name, type, version, value, zone_created, dropped) "+
					"SELECT zone, view, name, type, version, value, zone_created, ?2 FROM "+from+
					" zone = ?1 AND zone_created < ?2 AND version < ?2 AND value IS NOT NULL", zone, floor)
			}
		}
		_, _ = a.t.exec("DELETE FROM reserve WHERE "+scope+" AND zone_created < ?", zone, floor)
		_, _ = a.t.exec("DELETE FROM rrset WHERE zone = ? AND zone_created < ?", zone, floor)
		if _, err := a.t.exec("DELETE FROM item WHERE kind IN ('dnssec-key', 'dnssec', 'tsig-key', 'permission', 'scoped-permission', 'generate-rule', 'managed-key', 'managed-key-version', 'zone-cert', 'zone-cert-version') "+
			"AND zone = ? AND zone_created < ?", zone, floor); err != nil {
			return err
		}
		// What stays may have been inactive because of what goes.
		err := a.t.each("SELECT DISTINCT view, name FROM rrset WHERE zone = ? AND active = 0", args,
			func(scan func(...any) error) error {
				set := Key{Kind: KindRRset, Zone: k.Zone}
				err := scan(&set.View, nameColumn{&set.Name})
				a.touchName(set)
				return err
			})
		if err != nil {
			return err
		}
	default:
		zone := args[0]
		// A set newer than the deletion was never in the zone: it is only in its batch.
		for _, from := range []string{"rrset WHERE", "reserve WHERE kind = 'rrset' AND"} {
			if a.hasRRsetMeta {
				_, _ = a.t.exec("INSERT OR IGNORE INTO dropped_rrset (zone, view, name, type, version, value, meta, zone_created, dropped) "+
					"SELECT zone, view, name, type, version, value, meta, zone_created, ?3 FROM "+from+
					" zone = ?1 AND view = ?2 AND zone_created < ?3 AND version < ?3 AND value IS NOT NULL", zone, k.View, floor)
			} else {
				_, _ = a.t.exec("INSERT OR IGNORE INTO dropped_rrset (zone, view, name, type, version, value, zone_created, dropped) "+
					"SELECT zone, view, name, type, version, value, zone_created, ?3 FROM "+from+
					" zone = ?1 AND view = ?2 AND zone_created < ?3 AND version < ?3 AND value IS NOT NULL", zone, k.View, floor)
			}
		}
		_, _ = a.t.exec("DELETE FROM reserve WHERE "+scope+" AND zone_created < ?", zone, k.View, floor)
		_, _ = a.t.exec("DELETE FROM rrset WHERE zone = ? AND view = ? AND zone_created < ?", zone, k.View, floor)
		if _, err := a.t.exec("DELETE FROM item WHERE kind IN ('dnssec-key', 'dnssec', 'tsig-key', 'permission', 'scoped-permission', 'generate-rule', 'managed-key', 'managed-key-version', 'zone-cert', 'zone-cert-version') "+
			"AND zone = ? AND view = ? AND zone_created < ?", zone, k.View, floor); err != nil {
			return err
		}
		// What stays may have been inactive because of what goes.
		err := a.t.each("SELECT DISTINCT name FROM rrset WHERE zone = ? AND view = ? AND active = 0", args,
			func(scan func(...any) error) error {
				set := Key{Kind: KindRRset, Zone: k.Zone, View: k.View}
				err := scan(nameColumn{&set.Name})
				a.touchName(set)
				return err
			})
		if err != nil {
			return err
		}
	}
	for _, w := range full {
		r, err := a.load(w)
		if err != nil {
			return err
		}
		if err := a.refill(w, r); err != nil {
			return err
		}
	}
	if k.Kind == KindZone && k.View == "" {
		if err := a.voidNamedViews(k.Zone); err != nil {
			return err
		}
	}
	waiting, err := a.reserved(scope, args, 1)
	if err != nil {
		return err
	}
	for _, w := range waiting {
		if kinds[w.Kind].owner {
			continue // applyOwner / voidNamedViews does it
		}
		r, err := a.load(w)
		if err != nil {
			return err
		}
		if !r.version.IsZero() {
			continue
		}
		if r.content, err = a.takeReserve(w); err != nil {
			return err
		}
		if err := a.put(w, r); err != nil {
			return err
		}
	}
	return nil
}

// voidNamedViews voids named-view owner rows of zone whose creation or content precedes a.version,
// promoting any surviving reserve entry created at or above a.version.
func (a *applier) voidNamedViews(zone dns.Name) error {
	views := map[string]struct{}{}
	for k := range a.owners {
		if k.Kind == KindZone && k.Zone == zone && k.View != "" {
			views[k.View] = struct{}{}
		}
	}
	if err := a.t.each("SELECT view FROM item WHERE kind = 'zone' AND zone = ? AND view <> '' AND account = '' AND id = ''",
		[]any{nameKey(zone)}, func(scan func(...any) error) error {
			var view string
			if err := scan(&view); err != nil {
				return err
			}
			views[view] = struct{}{}
			return nil
		}); err != nil {
		return err
	}
	if len(views) == 0 {
		return nil
	}
	floor := Creations{Zone: a.version}
	for _, view := range slices.Sorted(maps.Keys(views)) {
		vk := ZoneViewKey(zone, view)
		vr, err := a.load(vk)
		if err != nil {
			return err
		}
		changed := false
		if !vr.created.IsZero() && vr.created.Less(a.version) {
			vr.created = Version{}
			changed = true
		}
		if !vr.version.IsZero() && vr.on.void(floor) {
			if vr.content, err = a.takeReserve(vk); err != nil {
				return err
			}
			changed = true
		}
		if changed {
			a.voided[vk] = struct{}{}
			a.change(vk)
			a.dirty = append(a.dirty, vk)
		}
	}
	return nil
}

// reserved returns the items, among the ones that the condition scope gives, with at least so many
// changes in reserve.
func (a *applier) reserved(scope string, args []any, least int) (out []Key, err error) {
	if empty, err := a.reserveEmpty(); err != nil || empty {
		return nil, err
	}
	err = a.t.each("SELECT zone, view, name, type, kind, account, id FROM reserve WHERE "+scope+
		" GROUP BY zone, view, name, type, kind, account, id HAVING count(*) >= ?", append(args[:len(args):len(args)], least),
		func(scan func(...any) error) error {
			var k Key
			err := scan(nameColumn{&k.Zone}, &k.View, nameColumn{&k.Name}, &k.Type, &k.Kind, &k.Account, &k.ID)
			out = append(out, k)
			return err
		})
	return out, err
}

// fill gives to the items of a batch that came before without its private parts the ones that it
// has now.
func (a *applier) fill(changes []preparedChange) error {
	for _, c := range changes {
		if len(c.Private) == 0 {
			continue
		}
		private := a.keys.seal(c.Key.privateRef(), c.Private)
		const waiting = " AND version = ? AND private_missing = 1"
		for _, u := range []struct {
			query string
			key   []any
		}{
			{"UPDATE item SET private = ?, private_missing = 0 WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?" + waiting,
				c.Key.itemArgs()},
			{"UPDATE reserve SET private = ?, private_missing = 0 WHERE zone = ? AND view = ? AND name = ? AND type = ? AND kind = ? " +
				"AND account = ? AND id = ?" + waiting, c.Key.changeArgs()},
		} {
			filled, err := a.t.exec(u.query, append(append([]any{private}, u.key...), a.version.bytes())...)
			if err != nil {
				return err
			}
			if n, err := filled.RowsAffected(); err != nil {
				return err
			} else if n > 0 {
				a.change(c.Key)
			}
		}
	}
	return nil
}

// applyItem changes an item that is not a zone or an account.
func (a *applier) applyItem(c preparedChange) error {
	floor, _, err := a.ownersOf(c.Key)
	if err != nil || c.Created.void(floor) {
		return err
	}
	r, err := a.load(c.Key)
	if err != nil {
		return err
	}
	if won, err := a.offer(c, r); err != nil || !won {
		return err
	}
	a.change(c.Key)
	if c.Value.Rejected != nil {
		a.rejected = append(a.rejected, ItemError{Index: c.index, Key: c.Key, Field: fieldOf(c.Value.Rejected), Err: c.Value.Rejected})
	}
	return a.put(c.Key, r)
}

// touchName says that the sets of a name changed. The type of the key does not matter.
func (a *applier) touchName(name Key) {
	name.Type = 0
	if _, ok := a.names[name]; !ok {
		a.names[name] = struct{}{}
		a.order = append(a.order, name)
	}
}

// put writes an item.
func (a *applier) put(k Key, r *row) error {
	if k.Kind == KindRRset {
		a.touchName(k)
		if !a.hasRRsetMeta {
			_, err := a.t.exec("INSERT INTO rrset (zone, view, name, type, version, value, zone_created, active) "+
				"VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1) "+
				"ON CONFLICT (zone, view, name, type) DO UPDATE SET version = ?5, value = ?6, zone_created = ?7, active = 1",
				append(k.rrsetArgs(), r.version.bytes(), r.value, r.on.Zone.bytes())...)
			return err
		}
		meta := r.meta
		if r.value == nil {
			meta = ""
		}
		// It counts as active until settle, which so finds whether it loses: see applier.lost.
		_, err := a.t.exec("INSERT INTO rrset (zone, view, name, type, version, value, meta, zone_created, active) "+
			"VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1) "+
			"ON CONFLICT (zone, view, name, type) DO UPDATE SET version = ?5, value = ?6, meta = ?7, zone_created = ?8, active = 1",
			append(k.rrsetArgs(), r.version.bytes(), r.value, meta, r.on.Zone.bytes())...)
		return err
	}
	if k.Kind == KindGroupRRset {
		a.touchName(k)
		_, err := a.t.exec("INSERT INTO group_rrset (id, name, type, version, value, group_created, active) "+
			"VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1) "+
			"ON CONFLICT (id, name, type) DO UPDATE SET version = ?4, value = ?5, group_created = ?6, active = 1",
			append(k.groupRRsetArgs(), r.version.bytes(), r.value, r.on.Group.bytes())...)
		return err
	}
	zoneCreated := r.on.Zone
	if kinds[k.Kind].group {
		// Group-scoped items in table item (KindRecordGroup, KindGroupPermission) have no zone lineage;
		// store their group_created lineage in item.zone_created.
		zoneCreated = r.on.Group
	}
	if k.Kind == KindZoneCertificate && k.ID == DefaultZoneCertID {
		a.markDefaultCertDirty(k.Zone)
	}
	_, err := a.t.exec("INSERT INTO item (kind, zone, view, account, id, version, value, private, private_missing, "+
		"zone_created, account_created, floor, created, newest) "+
		"VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) ON CONFLICT (kind, zone, view, account, id) "+
		"DO UPDATE SET version = ?6, value = ?7, private = ?8, private_missing = ?9, zone_created = ?10, account_created = ?11, "+
		"floor = ?12, created = ?13, newest = ?14",
		append(k.itemArgs(), r.version.bytes(), r.value, r.private, r.missing, zoneCreated.bytes(), r.on.Account.bytes(),
			r.floor.bytes(), r.created.bytes(), r.newest.bytes())...)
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
		if err := a.put(k, a.owners[k]); err != nil {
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
		if set.key.Kind == KindGroupRRset {
			if _, err := a.t.exec("UPDATE group_rrset SET active = ? WHERE id = ? AND name = ? AND type = ?",
				append([]any{active}, set.key.groupRRsetArgs()...)...); err != nil {
				return err
			}
		} else {
			if _, err := a.t.exec("UPDATE rrset SET active = ? WHERE zone = ? AND view = ? AND name = ? AND type = ?",
				append([]any{active}, set.key.rrsetArgs()...)...); err != nil {
				return err
			}
		}
		a.change(set.key)
		if !active {
			a.lost = append(a.lost, set.key)
		}
	}
	return nil
}

// wins applies the conflict-resolution rule of specs/008 to a set, given the version of the CNAME of
// its name and the newest one of the other types: the CNAME is the active one only when it is
// newer than all the others. At the top of a zone (or "@" of a record group), where no version
// accepts a CNAME, it never wins: it would take the SOA and the NS away.
func wins(k Key, cname, others Version) bool {
	isCNAME := k.Type == dns.TypeCNAME
	if k.Kind == KindGroupRRset {
		if k.Name.IsRoot() {
			return !isCNAME
		}
	} else if k.Name == k.Zone {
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
	if name.Kind == KindGroupRRset {
		if !a.hasRecordGroups {
			return nil, nil
		}
		args := name.groupRRsetArgs()
		err := a.t.each("SELECT type, version, active FROM group_rrset WHERE id = ? AND name = ? AND value IS NOT NULL",
			args[:2], func(scan func(...any) error) error {
				set := setState{key: name}
				if err := scan(&set.key.Type, &set.version, &set.active); err != nil {
					return err
				}
				sets = append(sets, set)
				return nil
			})
		return sets, err
	}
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
