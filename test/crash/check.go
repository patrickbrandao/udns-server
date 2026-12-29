package main

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// check opens a copy of a data folder that a process left behind, and compares all that it has
// with the model. pending is the step that was in progress, or nil: when the database has it, the
// model takes it, and recorded is true. From checked on are the steps whose batches are compared whole.
//
// The order says what went wrong: first each confirmed batch, then the step in progress. What the
// store answers and what the tables have are compared even if one of them is wrong already: the
// tables often have the cause.
func check(ctx context.Context, dir string, m *model, local store.ServerID, pending *step, checked int) (recorded bool, err error) {
	s, err := store.Open(ctx, dir)
	if err != nil {
		return false, fmt.Errorf("the server does not start again: %w", err)
	}
	defer func() { _ = s.Close() }()
	if local != 0 && s.ServerID() != local {
		return false, fmt.Errorf("the identity of the server changed from %s to %s", local, s.ServerID())
	}
	for _, a := range m.done[min(checked, len(m.done)):] {
		b, err := batchOf(ctx, s, a.Origin, a.Seq)
		if err != nil {
			return false, err
		}
		if b == nil {
			return false, fmt.Errorf("the confirmed batch %d of server %s (%s) is not in the database", a.Seq, a.Origin, a.Author)
		}
		if err := compareBatch(b, a.step); err != nil {
			return false, errors.Join(fmt.Errorf("the confirmed batch %d of server %s (%s): %w", a.Seq, a.Origin, a.Author, err),
				tablesOf(ctx, s, dir, m))
		}
	}
	after := "the start"
	if m.lastStep != "" {
		after = m.lastStep
	}
	state := "the confirmed batches are there, and nothing was being written after " + after + ", but"
	if pending != nil {
		found, err := findPending(ctx, s, m, local, pending)
		if err != nil {
			return false, err
		}
		recorded = found != nil
		state = "the batch in progress (" + pending.what() + ") is not recorded, and yet a part of it is there, or something was lost after " + after + ":"
		if recorded {
			state = "the batch in progress (" + pending.what() + ") is recorded, but not whole:"
			if !pending.Again {
				if err := compareBatch(found, m.done[len(m.done)-1].step); err != nil {
					return recorded, fmt.Errorf("%s %w", state, err)
				}
			}
		}
	}
	if err := compareStore(ctx, s, m); err != nil {
		return recorded, errors.Join(fmt.Errorf("%s %w", state, err), tablesOf(ctx, s, dir, m))
	}
	if err := tablesOf(ctx, s, dir, m); err != nil {
		return recorded, fmt.Errorf("%s %w", state, err)
	}
	left, err := unfinishedFiles(dir)
	if err == nil && len(left) > 0 {
		err = fmt.Errorf("files half written stay after a start: %v", left)
	}
	return recorded, err
}

// findPending returns the batch of the step in progress, if it is in the database, and then the model
// takes it. Otherwise it returns nil.
func findPending(ctx context.Context, s *store.Store, m *model, local store.ServerID, pending *step) (*store.Batch, error) {
	if pending.Again {
		// Only a private part that it brings tells whether it was applied.
		c := m.brings(pending)
		if c == nil {
			return nil, nil
		}
		b, err := s.BatchWithPrivate(ctx, pending.Version)
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		if err != nil || !slices.ContainsFunc(b.Changes, func(got store.Change) bool { return keyOf(got.Key) == c.Key && len(got.Private) > 0 }) {
			return nil, err
		}
		m.apply(pending, pending.Version, local)
		return &b, nil
	}
	origin, seq := pending.Origin, pending.Seq
	if origin == 0 {
		origin, seq = local, m.made[local]+1
	}
	b, err := batchOf(ctx, s, origin, seq)
	switch {
	case err != nil || b == nil:
		return nil, err
	case pending.Refused != "":
		return nil, fmt.Errorf("batch %d of server %s is in the database, and it is %s", seq, origin, pending.what())
	case pending.Origin == 0 && (b.Version.Server != local || !m.last.Less(b.Version)):
		return nil, fmt.Errorf("the last version seen went back: the batch in progress (%s) got version %s, and %s was there already",
			pending.what(), b.Version, m.last)
	}
	m.apply(pending, b.Version, local)
	return b, nil
}

// compareStore compares what the store answers with the model.
func compareStore(ctx context.Context, s *store.Store, m *model) error {
	if err := compareItems(ctx, s, m); err != nil {
		return err
	}
	if err := compareMissing(ctx, s, m); err != nil {
		return err
	}
	if err := memoryMatches(ctx, s); err != nil {
		return fmt.Errorf("after the restart: %w", err)
	}
	received, err := s.Received(ctx)
	if err != nil {
		return err
	}
	for origin := range m.received {
		if have, _ := m.summary(origin); received[origin] != have {
			return fmt.Errorf("%d batches of server %s count as received, not %d", received[origin], origin, have)
		}
	}
	return nil
}

// tablesOf closes the store and compares the tables of its database with the model.
func tablesOf(ctx context.Context, s *store.Store, dir string, m *model) error {
	if err := s.Close(); err != nil {
		return err
	}
	if err := checkDatabase(ctx, filepath.Join(dir, databaseFile), m); err != nil {
		return fmt.Errorf("in the database, after the restart: %w", err)
	}
	return nil
}

// batchOf returns a batch of the history, or nil if it is not there.
func batchOf(ctx context.Context, s *store.Store, origin store.ServerID, seq uint64) (*store.Batch, error) {
	found, err := s.Batches(ctx, origin, seq-1, 1)
	if err != nil || len(found) == 0 || found[0].Seq != seq {
		return nil, err
	}
	return &found[0], nil
}

func compareBatch(b *store.Batch, want *step) error {
	switch {
	case b.Author != want.Author:
		return fmt.Errorf("its author is %q, not %q", b.Author, want.Author)
	case b.Version != want.Version:
		return fmt.Errorf("its version is %s, not %s", b.Version, want.Version)
	case b.Source != want.Source:
		return fmt.Errorf("its source is %q, not %q", b.Source, want.Source)
	case len(b.Changes) != len(want.Changes):
		return fmt.Errorf("it has %d changes, not %d", len(b.Changes), len(want.Changes))
	}
	if err := compareTime(b.Time.UnixMilli(), want); err != nil {
		return err
	}
	for i := range b.Changes {
		got, want := &b.Changes[i], &want.Changes[i]
		if k := keyOf(got.Key); k != want.Key || got.Op != want.Op {
			return fmt.Errorf("change %d is %s of %s, not %s of %s", i+1, got.Op, k, want.Op, want.Key)
		}
		if got.Created != want.Created {
			return fmt.Errorf("change %d, of %s, is under the creations %v, not %v", i+1, want.Key, got.Created, want.Created)
		}
		if has := len(got.Private) > 0 || got.PrivateOmitted; has != (want.Value.Private != nil) {
			return fmt.Errorf("change %d, of %s: it has a private part: %t", i+1, want.Key, has)
		}
		if a, b := contentOf(got.Value), want.Value.content(0, want.Key); a != b {
			return fmt.Errorf("change %d, of %s, has %s, not %s", i+1, want.Key, short(a), short(b))
		}
		if a, b := contentOf(got.Previous), want.Previous.content(0, want.Key); a != b {
			return fmt.Errorf("change %d, of %s, has the previous value %s, not %s", i+1, want.Key, short(a), short(b))
		}
		if got.PreviousVersion != want.PreviousVersion {
			return fmt.Errorf("change %d, of %s, has the previous version %s, not %s", i+1, want.Key, got.PreviousVersion, want.PreviousVersion)
		}
		if got.Seen != want.Seen {
			return fmt.Errorf("change %d, of %s, says that the newest version seen of the zone was %s, not %s", i+1, want.Key, got.Seen, want.Seen)
		}
	}
	return nil
}

// clockSlack is how far the time of an edit may be from the moment when it was asked for, when nothing else tells it:
// the machine may be very busy, and its clock may be set meanwhile.
const clockSlack = 10 * time.Minute

// compareTime compares the time of a batch, in milliseconds.
func compareTime(got int64, want *step) error {
	asked := int64(want.Asked) //nolint:gosec // G115: milliseconds of this century, as the ones below
	switch {
	case want.Time != 0 && got != int64(want.Time): //nolint:gosec // G115
		return fmt.Errorf("its time is %d, not %d", got, want.Time)
	case want.Time == 0 && got > int64(want.Version.Time): //nolint:gosec // G115
		return fmt.Errorf("its time is %d, after its version, of %d", got, want.Version.Time)
	case want.Time == 0 && asked != 0 && time.Duration(max(got-asked, asked-got))*time.Millisecond > clockSlack:
		return fmt.Errorf("its time is %d, and it was asked for at %d", got, asked)
	}
	return nil
}

// content returns a value in a form that can be compared. The serial of a SOA record is the one of
// the newest version of its zone.
func (v *value) content(serial uint32, k key) string {
	if v.Data == nil {
		return v.Object
	}
	data := v.Data
	if k.Type == dns.TypeSOA {
		soa, err := dns.ReadSOA(data[0])
		if err != nil {
			panic(err) // the script made it
		}
		soa.Serial = serial
		data = [][]byte{soa.AppendData(nil)}
	}
	return textOf(v.TTL, data)
}

func contentOf(v store.Value) string {
	if v.Raw != nil {
		return textOf(v.Raw.TTL, v.Raw.Data)
	}
	return string(v.Data)
}

// compareItems compares every item of the database with the model, in both directions.
func compareItems(ctx context.Context, s *store.Store, m *model) error {
	var items []store.Item
	for _, kind := range []store.Kind{store.KindZone, store.KindDNSSECKey, store.KindAccount, store.KindToken,
		store.KindPermission, store.KindTSIGKey, store.KindServer, store.KindRecordGroup, store.KindGroupRRset} {
		found, err := s.Items(ctx, store.Query{Kind: kind})
		if err != nil {
			return err
		}
		items = append(items, found...)
	}
	for i := range zoneCount {
		zone := mustName(zoneKey(i).Zone)
		found, err := s.Items(ctx, store.Query{Kind: store.KindRRset, Zone: &zone})
		if err != nil {
			return err
		}
		items = append(items, found...)
	}
	there := map[key]bool{}
	for i := range items {
		item := &items[i]
		k := keyOf(item.Key)
		there[k] = true
		if !m.exists(k) {
			return fmt.Errorf("%s exists, with version %s", k, item.Version)
		}
		want := m.current(k)
		if item.Version != want.version {
			return fmt.Errorf("%s has version %s, not %s", k, item.Version, want.version)
		}
		serial := m.newest[k.Zone].Serial()
		if k.Type == dns.TypeSOA {
			if zs := s.ZoneSerial(item.Key.Zone); zs != 0 && dns.SerialCompare(zs, serial) >= 0 {
				serial = zs
			}
		}
		if got, want := contentOf(item.Value), want.Value.content(serial, k); got != want {
			return fmt.Errorf("%s has %s, not %s", k, short(got), short(want))
		}
		if want := (k.Kind != store.KindRRset && k.Kind != store.KindGroupRRset) || m.active(k); item.Active != want {
			return fmt.Errorf("%s is in use: %t, not %t", k, item.Active, want)
		}
		if k.Kind == store.KindZone && item.Newest != m.newest[k.Zone] {
			return fmt.Errorf("%s: its newest version is %s, not %s", k, item.Newest, m.newest[k.Zone])
		}
		if k.Kind == store.KindRecordGroup && item.Newest != m.newestGroup[k.ID] {
			return fmt.Errorf("%s: its newest version is %s, not %s", k, item.Newest, m.newestGroup[k.ID])
		}
		if item.PrivateMissing != want.missing {
			return fmt.Errorf("%s: its private part has still to arrive: %t, not %t", k, item.PrivateMissing, want.missing)
		}
		if want.Value.Private != nil && !want.missing {
			private, err := s.Private(ctx, item.Key)
			if err != nil {
				return err
			}
			if string(private.Reveal()) != string(want.Value.Private) {
				return fmt.Errorf("%s has another private part", k)
			}
		}
	}
	for _, k := range m.keys(func(key) bool { return true }) {
		if !there[k] {
			return fmt.Errorf("%s, with version %s, does not exist", k, m.current(k).version)
		}
	}
	return nil
}

// openDatabase opens the file without the store, only to read.
func openDatabase(path string) (*sql.DB, error) {
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	return sql.Open("sqlite", dsn.String())
}

// checkDatabase reads the file from scratch, without the store, which must be closed.
func checkDatabase(ctx context.Context, path string, m *model) error {
	db, err := openDatabase(path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := checkIntegrity(ctx, db); err != nil {
		return err
	}
	var last store.Version
	if err := db.QueryRowContext(ctx, "SELECT last FROM clock").Scan(&last); err != nil {
		return err
	}
	switch {
	case last.Less(m.last):
		return fmt.Errorf("the last version seen went back: it is %s, and the database has a batch with %s", last, m.last)
	case m.last.Less(last):
		return fmt.Errorf("the last version seen is %s, and no batch is newer than %s", last, m.last)
	}
	var batches, changes int
	if err := db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM batch), (SELECT count(*) FROM change)").Scan(&batches, &changes); err != nil {
		return err
	}
	if batches != len(m.done) || changes != m.changes {
		return fmt.Errorf("the history has %d batches with %d changes, not %d with %d", batches, changes, len(m.done), m.changes)
	}
	return errors.Join(compareTables(ctx, db, m), compareOrigins(ctx, db, m), compareDisplaced(ctx, db, m))
}

func checkIntegrity(ctx context.Context, db *sql.DB) error {
	var answer string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&answer); err != nil {
		return fmt.Errorf("integrity_check: %w", err)
	}
	if answer != "ok" {
		return fmt.Errorf("integrity_check: %s", answer)
	}
	var orphans int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM pragma_foreign_key_check").Scan(&orphans); err != nil {
		return fmt.Errorf("foreign_key_check: %w", err)
	}
	if orphans > 0 {
		return fmt.Errorf("foreign_key_check: %d rows without the one that they belong to", orphans)
	}
	return nil
}

// makeOldDatabase leaves in dir a database of schema version 1, as the first version of the
// program made it: the one that the next start has to copy and migrate.
func makeOldDatabase(ctx context.Context, dir string) (id store.ServerID, err error) {
	s, err := store.Open(ctx, dir)
	if err != nil {
		return 0, err
	}
	id = s.ServerID()
	if err := s.Close(); err != nil {
		return 0, err
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, databaseFile))
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	db.SetMaxOpenConns(1)
	// What refers to another table goes before it.
	var drop string
	if err := db.QueryRowContext(ctx, "SELECT group_concat('DROP TABLE ' || name || ';', ' ' ORDER BY name = 'batch') FROM sqlite_schema "+
		"WHERE type = 'table' AND name <> 'server'").Scan(&drop); err != nil {
		return 0, err
	}
	_, err = db.ExecContext(ctx, drop+" PRAGMA user_version = 1; VACUUM")
	return id, err
}

// checkSchemaCopy checks the copies of the database made before migrations (specs/004, specs/007).
// dir must contain between 1 and keptSchemaCopies valid udns.db.schema-<n> copies with
// 1 <= n < current schema version. When migratedFrom is in 1..current-1 (a migration ran on dir),
// udns.db.schema-<migratedFrom> must be present. Every copy present must be intact, have
// PRAGMA user_version == n, and have count(*) FROM server == 1.
func checkSchemaCopy(ctx context.Context, dir string, migratedFrom int) error {
	current, err := databaseSchemaVersion(ctx, filepath.Join(dir, databaseFile))
	if err != nil {
		return fmt.Errorf("%s: %w", databaseFile, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type copyEntry struct {
		name    string
		version int
	}
	var copies []copyEntry
	hasVersion := map[int]bool{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, schemaCopyPrefix) {
			continue
		}
		version, ok := parseSchemaCopy(name)
		if !ok {
			return fmt.Errorf("%s: invalid migration copy name", name)
		}
		if version >= current {
			return fmt.Errorf("%s: schema version %d is not below the current schema version %d", name, version, current)
		}
		copies = append(copies, copyEntry{name: name, version: version})
		hasVersion[version] = true
	}
	if len(copies) == 0 {
		return errors.New("the schema was migrated without a copy of the database")
	}
	slices.SortFunc(copies, func(a, b copyEntry) int { return cmp.Compare(a.version, b.version) })
	if len(copies) > keptSchemaCopies {
		names := make([]string, len(copies))
		for i, c := range copies {
			names[i] = c.name
		}
		return fmt.Errorf("the data folder has %d migration copies (%v), more than %d", len(copies), names, keptSchemaCopies)
	}
	if migratedFrom > 0 && migratedFrom < current && !hasVersion[migratedFrom] {
		return fmt.Errorf("the schema was migrated from version %d without %s", migratedFrom, schemaCopyFile(migratedFrom))
	}
	for _, c := range copies {
		if err := checkOneSchemaCopy(ctx, filepath.Join(dir, c.name), c.name, c.version); err != nil {
			return err
		}
	}
	return nil
}

func databaseSchemaVersion(ctx context.Context, path string) (int, error) {
	db, err := openDatabase(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = db.Close() }()
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return 0, err
	}
	return version, nil
}

func checkOneSchemaCopy(ctx context.Context, path, name string, wantVersion int) error {
	db, err := openDatabase(path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := checkIntegrity(ctx, db); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	var version, servers int
	if err := db.QueryRowContext(ctx, "SELECT user_version, (SELECT count(*) FROM server) FROM pragma_user_version").Scan(&version, &servers); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if version != wantVersion || servers != 1 {
		return fmt.Errorf("%s: schema version %d with %d servers (want version %d with 1 server)", name, version, servers, wantVersion)
	}
	return nil
}
