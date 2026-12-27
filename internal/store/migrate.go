package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	sqlite3 "modernc.org/sqlite/lib"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	// applicationID marks the database as one of this program ("uDNS"), in the header of the
	// file, where the file command and SQLite look for it.
	applicationID = 0x75444e53

	// keptCopies is how many copies of the database made before a migration are kept (specs/004).
	keptCopies = 2

	// tmpSuffix ends the name of a file that is still being written.
	tmpSuffix = ".tmp"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// SchemaVersion returns the latest SQLite schema version known to this binary.
func SchemaVersion() int {
	migrations, err := loadMigrations(migrationFiles)
	if err != nil {
		return 0
	}
	return len(migrations)
}

// migration takes the database from schema version version-1 to version.
type migration struct {
	version int
	name    string
	sql     string
}

var (
	migrationName = regexp.MustCompile(`^([0-9]{4})_([a-z0-9_]+)\.sql$`)
	copyName      = regexp.MustCompile(`^` + regexp.QuoteMeta(databaseFile) + `\.schema-([1-9][0-9]*)$`)
)

// loadMigrations reads the migrations of the program: files NNNN_name.sql, numbered from 1
// without gaps. The content of a published migration never changes.
func loadMigrations(files fs.FS) ([]migration, error) {
	names, err := fs.Glob(files, "migrations/*")
	if err != nil {
		return nil, fmt.Errorf("list the migrations: %w", err)
	}
	slices.Sort(names)
	var out []migration
	for i, name := range names {
		parts := migrationName.FindStringSubmatch(filepath.Base(name))
		if parts == nil {
			return nil, fmt.Errorf("migration %s: the name is not NNNN_name.sql", name)
		}
		version, err := strconv.Atoi(parts[1])
		if err != nil || version != i+1 {
			return nil, fmt.Errorf("migration %s: expected number %04d", name, i+1)
		}
		content, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, fmt.Errorf("read the migration %s: %w", name, err)
		}
		out = append(out, migration{version: version, name: parts[2], sql: string(content)})
	}
	if len(out) == 0 {
		return nil, errors.New("the program has no migrations")
	}
	return out, nil
}

// schemaVersion returns the version of the schema of the database, 0 for a new one, and
// refuses the database of another program or of a newer version of this one.
func schemaVersion(ctx context.Context, db *sql.DB, known int) (int, error) {
	var version, application, tables int
	err := view(ctx, db, func(t *txn) error {
		_, err := t.get("SELECT user_version, application_id, (SELECT count(*) FROM sqlite_schema) "+
			"FROM pragma_user_version, pragma_application_id", nil, &version, &application, &tables)
		return err
	})
	switch {
	case primaryCode(err) == sqlite3.SQLITE_ERROR:
		// The statements are right, so it is the header of the file that SQLite does not
		// accept ("unsupported file format").
		return 0, fmt.Errorf("%w: %w", ErrCorrupt, err)
	case err != nil:
		return 0, err
	case version == 0 && application == 0 && tables == 0:
		return 0, nil
	case application != applicationID || version < 1:
		return 0, ErrNotOurs
	case version > known:
		return 0, fmt.Errorf("%w: its schema is version %d, and this program knows up to version %d; "+
			"use the newer program; to roll back in a multi-node group, rejoin cleanly with an empty database "+
			"and remove the old server identity from peers; only on a standalone server (or full simultaneous group "+
			"rollback), restore a copy made before the migration (%s or of a lower version)",
			ErrNewerSchema, version, known, copyFile(known))
	}
	return version, nil
}

// migrate applies the migrations after version from, each in a transaction of its own, so
// that an interruption leaves the database at the version before or after one of them. A
// database that already has data is copied first.
func (s *Store) migrate(ctx context.Context, from int, migrations []migration) error {
	if from == len(migrations) {
		if err := s.rotateExcessCopies(from); err != nil {
			s.warn("old copies of the database were not removed: %v", err)
		}
		return nil
	}
	if from > 0 {
		if err := s.copyDatabase(ctx, from); err != nil {
			return fmt.Errorf("copy the database before the migration: %w", err)
		}
	}
	for _, m := range migrations[from:] {
		err := s.write(ctx, func(t *txn) error {
			if _, err := t.exec(m.sql); err != nil {
				return err
			}
			if m.version == 8 && m.name == "rrset_meta" {
				if err := migrate0008RRsetMeta(t); err != nil {
					return err
				}
			}
			if m.version == 9 && m.name == "secondary_rrsig" {
				if err := migrate0009SecondaryRRSIG(t); err != nil {
					return err
				}
			}
			// Both are in the header of the file and part of the transaction. A PRAGMA takes
			// no parameters.
			_, err := t.exec(fmt.Sprintf("PRAGMA application_id = %d; PRAGMA user_version = %d", applicationID, m.version))
			return err
		})
		if err != nil {
			return fmt.Errorf("migration %04d_%s: %w", m.version, m.name, err)
		}
	}
	if from > 0 {
		// Only now: while a migration fails at every start, no copy is lost.
		if err := s.rotateCopies(from); err != nil {
			s.warn("old copies of the database were not removed: %v", err)
		}
	}
	return nil
}

// copyFile is the name of the copy of a database of the given schema version.
func copyFile(version int) string { return fmt.Sprintf("%s.schema-%d", databaseFile, version) }

// copyDatabase writes a copy of the database, whole and in a single file, named after its
// schema version. There is one per version: an attempt repeated after a failure replaces its
// own copy, and neither fills the disk nor pushes out the copy of an earlier version.
func (s *Store) copyDatabase(ctx context.Context, version int) error {
	name := copyFile(version)
	tmp := name + tmpSuffix
	// SQLite accepts an existing file if it is empty, and keeps its mode.
	if err := s.dir.create(tmp, nil); err != nil {
		return err
	}
	if _, err := s.writer.ExecContext(ctx, "VACUUM INTO ?", filepath.Join(s.dir.path, tmp)); err != nil {
		_ = s.dir.remove(tmp)
		return dbError("write "+tmp, err)
	}
	if err := s.dir.syncFile(tmp); err != nil {
		_ = s.dir.remove(tmp)
		return err
	}
	return s.dir.replace(tmp, name)
}

// rotateCopies removes the copies of the lowest schema versions, and never the one just made.
// The dates of the files say nothing: copying or restoring a file changes them.
func (s *Store) rotateCopies(current int) error {
	entries, err := s.dir.list()
	if err != nil {
		return err
	}
	var versions []int
	for _, entry := range entries {
		parts := copyName.FindStringSubmatch(entry.Name())
		if parts == nil {
			continue
		}
		// A number that does not fit is not a version of this program.
		if version, err := strconv.Atoi(parts[1]); err == nil && version != current {
			versions = append(versions, version)
		}
	}
	slices.Sort(versions)
	for _, version := range versions[:max(0, len(versions)-(keptCopies-1))] {
		if err := s.dir.remove(copyFile(version)); err != nil {
			return err
		}
	}
	return nil
}

// rotateExcessCopies removes excess migration copies of schema versions below current, keeping
// at most keptCopies. It closes the narrow window where a crash happened right after the last
// migration committed and before rotateCopies ran.
func (s *Store) rotateExcessCopies(current int) error {
	entries, err := s.dir.list()
	if err != nil {
		return err
	}
	var versions []int
	for _, entry := range entries {
		parts := copyName.FindStringSubmatch(entry.Name())
		if parts == nil {
			continue
		}
		if version, err := strconv.Atoi(parts[1]); err == nil && version < current {
			versions = append(versions, version)
		}
	}
	slices.Sort(versions)
	for _, version := range versions[:max(0, len(versions)-keptCopies)] {
		if err := s.dir.remove(copyFile(version)); err != nil {
			return err
		}
	}
	return nil
}

// migrate0008RRsetMeta backfills legacy KindZone ZoneData.RRsetMeta entries into rrset.meta
// and strips "rrset_meta" from migrated KindZone rows within the migration 0008 transaction.
func migrate0008RRsetMeta(t *txn) error {
	type legacyZone struct {
		zone  []byte
		value []byte
	}
	var rows []legacyZone
	if err := t.each(
		`SELECT zone, value FROM item
		 WHERE kind = 'zone' AND view = '' AND account = '' AND id = ''
		 AND value IS NOT NULL AND instr(CAST(value AS TEXT), '"rrset_meta"') > 0`,
		nil,
		func(scan func(...any) error) error {
			var z, v []byte
			if err := scan(&z, &v); err != nil {
				return err
			}
			rows = append(rows, legacyZone{zone: cloneBlob(z), value: cloneBlob(v)})
			return nil
		},
	); err != nil {
		return err
	}
	for _, row := range rows {
		zd := ParseZoneData(row.value)
		for _, mk := range slices.Sorted(maps.Keys(zd.RRsetMeta)) {
			mv := zd.RRsetMeta[mk]
			if mv.IsZero() {
				continue
			}
			owner, typ, ok := parseRRsetMetaKey(mk)
			if !ok {
				continue
			}
			encoded := EncodeRRsetMeta(mv)
			if len(encoded) == 0 {
				continue
			}
			if _, err := t.exec(
				`UPDATE rrset SET meta = ?
				 WHERE zone = ? AND view = '' AND name = ? AND type = ? AND value IS NOT NULL AND meta = ''`,
				string(encoded), row.zone, nameKey(owner), int64(typ),
			); err != nil {
				return err
			}
		}
		obj := map[string]json.RawMessage{}
		if err := json.Unmarshal(row.value, &obj); err != nil {
			continue
		}
		if _, has := obj["rrset_meta"]; !has {
			continue
		}
		delete(obj, "rrset_meta")
		var cleaned []byte
		if len(obj) == 0 {
			cleaned = []byte(`{}`)
		} else {
			var err error
			cleaned, err = json.Marshal(obj)
			if err != nil {
				return err
			}
		}
		if _, err := t.exec(
			`UPDATE item SET value = ? WHERE kind = 'zone' AND zone = ? AND view = '' AND account = '' AND id = ''`,
			cleaned, row.zone,
		); err != nil {
			return err
		}
	}
	return nil
}

// migrate0009SecondaryRRSIG splits legacy collapsed local_secondary_rrset RRSIG rows (where
// covered_type = 0) into one row per covered RRtype (RFC 4034 §3.1) while recovering per-type
// TTLs from sibling RRsets or RRSIG Original TTL fields.
func migrate0009SecondaryRRSIG(t *txn) error {
	type legacyRow struct {
		zone  []byte
		owner []byte
		ttl   int64
		rdata []byte
	}
	var rows []legacyRow
	if err := t.each(
		`SELECT zone, owner, ttl, rdata FROM local_secondary_rrset WHERE rrtype = ? AND covered_type = 0`,
		[]any{int64(dns.TypeRRSIG)},
		func(scan func(...any) error) error {
			var z, o, rd []byte
			var ttl int64
			if err := scan(&z, &o, &ttl, &rd); err != nil {
				return err
			}
			rows = append(rows, legacyRow{zone: cloneBlob(z), owner: cloneBlob(o), ttl: ttl, rdata: cloneBlob(rd)})
			return nil
		},
	); err != nil {
		return err
	}
	for _, row := range rows {
		var rdata [][]byte
		if err := json.Unmarshal(row.rdata, &rdata); err != nil {
			continue
		}
		groups := make(map[uint16][][]byte)
		var order []uint16
		for _, d := range rdata {
			var cov uint16
			if len(d) >= 2 {
				cov = binary.BigEndian.Uint16(d[:2])
			}
			if _, ok := groups[cov]; !ok {
				order = append(order, cov)
			}
			groups[cov] = append(groups[cov], d)
		}
		if _, err := t.exec(
			`DELETE FROM local_secondary_rrset WHERE zone = ? AND owner = ? AND rrtype = ? AND covered_type = 0`,
			row.zone, row.owner, int64(dns.TypeRRSIG),
		); err != nil {
			return err
		}
		for _, cov := range order {
			g := groups[cov]
			ttl := row.ttl
			if len(order) > 1 && cov > 0 {
				var sibTTL int64
				found, err := t.get(
					`SELECT ttl FROM local_secondary_rrset WHERE zone = ? AND owner = ? AND rrtype = ? AND covered_type = 0`,
					[]any{row.zone, row.owner, int64(cov)}, &sibTTL,
				)
				if err != nil {
					return err
				}
				if found {
					ttl = sibTTL
				} else if len(g) > 0 && len(g[0]) >= 8 {
					if origTTL := binary.BigEndian.Uint32(g[0][4:8]); origTTL <= dns.MaxTTL {
						ttl = int64(origTTL)
					}
				}
			}
			encoded, err := json.Marshal(g)
			if err != nil {
				return err
			}
			if _, err := t.exec(`
				INSERT INTO local_secondary_rrset (zone, owner, rrtype, covered_type, ttl, rdata)
				VALUES (?, ?, ?, ?, ?, ?)
			`, row.zone, row.owner, int64(dns.TypeRRSIG), int64(cov), ttl, encoded); err != nil {
				return err
			}
		}
	}
	return nil
}
