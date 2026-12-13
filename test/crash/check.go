package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// check opens a copy of a data folder that a process left behind, and compares all that it has
// with the model. pending is the step that was in progress, or nil: when the database has it, the
// model takes it. From checked on are the steps whose batches are compared whole.
//
// The order says what went wrong: first each confirmed batch, then the step in progress.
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
		b, err := batchOf(ctx, s, a.origin, a.seq)
		if err != nil {
			return false, err
		}
		if b == nil {
			return false, fmt.Errorf("the confirmed batch %d of server %s (%s) is not in the database", a.seq, a.origin, a.Author)
		}
		if err := compareBatch(b, &a); err != nil {
			return false, fmt.Errorf("the confirmed batch %d of server %s (%s): %w", a.seq, a.origin, a.Author, err)
		}
	}
	state := "the confirmed batches are there, and nothing else was being written, but"
	if pending != nil {
		state = "the batch in progress (" + pending.Author + ") is not recorded, and yet a part of it is there, or something else was lost:"
		origin := pending.Origin
		if origin == 0 {
			origin = local
		}
		b, err := batchOf(ctx, s, origin, m.seq[origin]+1)
		if err != nil {
			return false, err
		}
		if b != nil {
			m.apply(pending, b.Version, local)
			recorded = true
			state = "the batch in progress (" + pending.Author + ") is recorded, but not whole:"
			if err := compareBatch(b, &m.done[len(m.done)-1]); err != nil {
				return recorded, fmt.Errorf("%s %w", state, err)
			}
		}
	}
	if err := compareItems(ctx, s, m); err != nil {
		return recorded, fmt.Errorf("%s %w", state, err)
	}
	if err := memoryMatches(ctx, s); err != nil {
		return recorded, fmt.Errorf("after the restart: %w", err)
	}
	received, err := s.Received(ctx)
	if err != nil {
		return recorded, err
	}
	for origin, seq := range m.seq {
		if received[origin] != seq {
			return recorded, fmt.Errorf("%s %d batches of server %s count as received, not %d", state, received[origin], origin, seq)
		}
	}
	if err := s.Close(); err != nil {
		return recorded, err
	}
	if err := checkDatabase(ctx, filepath.Join(dir, databaseFile), m); err != nil {
		return recorded, fmt.Errorf("after the restart: %w", err)
	}
	left, err := unfinishedFiles(dir)
	if err == nil && len(left) > 0 {
		err = fmt.Errorf("files half written stay after a start: %v", left)
	}
	return recorded, err
}

// batchOf returns a batch of the history, or nil if it is not there.
func batchOf(ctx context.Context, s *store.Store, origin store.ServerID, seq uint64) (*store.Batch, error) {
	found, err := s.Batches(ctx, origin, seq-1, 1)
	if err != nil || len(found) == 0 || found[0].Seq != seq {
		return nil, err
	}
	return &found[0], nil
}

func compareBatch(b *store.Batch, want *applied) error {
	switch {
	case b.Author != want.Author:
		return fmt.Errorf("its author is %q, not %q", b.Author, want.Author)
	case b.Version != want.version || want.Origin != 0 && b.Version != want.Version:
		return fmt.Errorf("its version is %s, not %s", b.Version, want.version)
	case len(b.Changes) != len(want.Changes):
		return fmt.Errorf("it has %d changes, not %d", len(b.Changes), len(want.Changes))
	}
	for i := range b.Changes {
		got, want := &b.Changes[i], &want.Changes[i]
		if k := keyOf(got.Key); k != want.Key || (got.Op == store.OpDelete) != (want.Op == store.OpDelete) {
			return fmt.Errorf("change %d is %s of %s, not %s of %s", i+1, got.Op, k, want.Op, want.Key)
		}
		if a, b := contentOf(got.Value), want.Value.content(store.Version{}, want.Key); a != b {
			return fmt.Errorf("change %d, of %s, has %s, not %s", i+1, want.Key, short(a), short(b))
		}
	}
	return nil
}

// content returns a value in a form that can be compared. The serial of a SOA record is the one of
// the newest version of its zone.
func (v *value) content(newest store.Version, k key) string {
	if v.Data == nil {
		return v.Object
	}
	data := v.Data
	if k.Type == dns.TypeSOA {
		soa, err := dns.ReadSOA(data[0])
		if err != nil {
			panic(err) // the script made it
		}
		soa.Serial = newest.Serial()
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
	for _, kind := range []store.Kind{store.KindZone, store.KindDNSSECKey, store.KindAccount, store.KindToken} {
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
	missing := m.keys(func(key) bool { return true })
	there := map[key]bool{}
	for i := range items {
		item := &items[i]
		k := keyOf(item.Key)
		there[k] = true
		want, exists := m.items[k]
		if !exists {
			return fmt.Errorf("%s exists, with version %s", k, item.Version)
		}
		if item.Version != want.version {
			return fmt.Errorf("%s has version %s, not %s", k, item.Version, want.version)
		}
		if got, want := contentOf(item.Value), want.content(m.newest[k.Zone], k); got != want {
			return fmt.Errorf("%s has %s, not %s", k, short(got), short(want))
		}
		if k.Kind == store.KindZone && item.Newest != m.newest[k.Zone] {
			return fmt.Errorf("%s: its newest version is %s, not %s", k, item.Newest, m.newest[k.Zone])
		}
		if want.Private != nil {
			private, err := s.Private(ctx, item.Key)
			if err != nil {
				return err
			}
			if string(private.Reveal()) != string(want.Private) {
				return fmt.Errorf("%s has another private part", k)
			}
		}
	}
	for _, k := range missing {
		if !there[k] {
			return fmt.Errorf("%s, with version %s, does not exist", k, m.items[k].version)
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
	return nil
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

// checkSchemaCopy checks the copy that a migration from schema version 1 makes before it changes
// anything: it has to be there from then on, whole.
func checkSchemaCopy(ctx context.Context, dir string) error {
	path := filepath.Join(dir, schemaCopy)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return errors.New("the schema was migrated without a copy of the database")
	}
	db, err := openDatabase(path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := checkIntegrity(ctx, db); err != nil {
		return fmt.Errorf("%s: %w", schemaCopy, err)
	}
	var version, servers int
	if err := db.QueryRowContext(ctx, "SELECT user_version, (SELECT count(*) FROM server) FROM pragma_user_version").Scan(&version, &servers); err != nil {
		return fmt.Errorf("%s: %w", schemaCopy, err)
	}
	if version != 1 || servers != 1 {
		return fmt.Errorf("%s: schema version %d with %d servers", schemaCopy, version, servers)
	}
	return nil
}
