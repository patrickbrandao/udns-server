package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

func TestProgramMigrations(t *testing.T) {
	migrations, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations {
		// Each one runs inside a transaction of the program, which also sets the version.
		for _, word := range []string{"COMMIT", "ROLLBACK", "PRAGMA", "ATTACH", "VACUUM"} {
			if strings.Contains(strings.ToUpper(m.sql), word) {
				t.Errorf("migration %04d_%s uses %s", m.version, m.name, word)
			}
		}
	}

	for name, files := range map[string]fs.FS{
		"none":     fstest.MapFS{},
		"gap":      fstest.MapFS{"migrations/0001_a.sql": {}, "migrations/0003_b.sql": {}},
		"repeated": fstest.MapFS{"migrations/0001_a.sql": {}, "migrations/0001_b.sql": {}},
		"name":     fstest.MapFS{"migrations/1_a.sql": {}},
		"folder":   fstest.MapFS{"migrations/0001_a.sql": {Mode: fs.ModeDir}},
	} {
		if _, err := loadMigrations(files); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMigrationCopiesFirst(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, 2)
	id := s.ServerID()
	mustExec(t, s, "INSERT INTO item (id, value) VALUES (5000, 'kept')")
	closeTest(t, s)
	if entries, err := filepath.Glob(filepath.Join(dir, databaseFile+".*")); err != nil || len(entries) > 0 {
		t.Errorf("a new database was copied: %v %v", entries, err)
	}

	s = openTest(t, dir, 3)
	if s.ServerID() != id || queryInt(t, s, "SELECT size FROM item WHERE id = 5000") != 4 {
		t.Error("the migration lost data")
	}
	closeTest(t, s)
	if info, err := os.Stat(filepath.Join(dir, copyFile(2))); err != nil || info.Mode() != 0o600 {
		t.Fatalf("copy: %v %v", info, err)
	}

	// The program of the version before refuses the database and explains the two rollback
	// paths (rejoin cleanly in a multi-node group; restore the copy only on a standalone
	// server or full simultaneous group rollback, D-0066).
	_, err := open(t.Context(), dir, testMigrations(2))
	if !errors.Is(err, ErrNewerSchema) ||
		!strings.Contains(err.Error(), databaseFile+".schema-2") ||
		!strings.Contains(err.Error(), "multi-node group") ||
		!strings.Contains(err.Error(), "standalone server") {
		t.Errorf("program older than the database: %v", err)
	}
	writeFile(t, filepath.Join(dir, databaseFile), readFile(t, filepath.Join(dir, copyFile(2))))
	s = openTest(t, dir, 2)
	if s.ServerID() != id || queryInt(t, s, "SELECT count(*) FROM item WHERE id = 5000") != 1 {
		t.Error("the copy lost data")
	}
}

// A migration that fails at every start keeps the database, its one copy and the older ones.
func TestFailingMigration(t *testing.T) {
	dir := t.TempDir()
	closeTest(t, openTest(t, dir, 2))
	// The dates are in the opposite order of the versions, as after a restoration.
	old := []string{filepath.Join(dir, copyFile(8)), filepath.Join(dir, copyFile(9)), filepath.Join(dir, copyFile(10))}
	for i, path := range old {
		writeFile(t, path, []byte("older copy"))
		when := time.Now().Add(time.Duration(-i-1) * time.Hour)
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
	}
	broken := testMigrations(3)
	broken[2].sql += "INSERT INTO nowhere VALUES (1);"
	for range 3 {
		if _, err := open(t.Context(), dir, broken); err == nil || !strings.Contains(err.Error(), "0003_rebuild") {
			t.Fatalf("broken migration: %v", err)
		}
	}
	for _, path := range append(old, filepath.Join(dir, copyFile(2))) {
		if !exists(t, path) {
			t.Errorf("%s was lost", path)
		}
	}
	s := openTest(t, dir, 2)
	if got := queryInt(t, s, "SELECT count(*) FROM item"); got != 2000 {
		t.Errorf("%d rows after the failures", got)
	}
	closeTest(t, s)

	// When it succeeds, two copies stay: the one just made and, of the others, the one of the
	// highest version.
	closeTest(t, openTest(t, dir, 3))
	for path, want := range map[string]bool{old[0]: false, old[1]: false, old[2]: true, filepath.Join(dir, copyFile(2)): true} {
		if exists(t, path) != want {
			t.Errorf("%s exists: %v, want %v", filepath.Base(path), !want, want)
		}
	}
}

// Copies that cannot be removed do not stop a server whose migration succeeded.
func TestOldCopiesNotRemoved(t *testing.T) {
	dir := t.TempDir()
	closeTest(t, openTest(t, dir, 2))
	for _, version := range []int{7, 8} {
		if err := os.MkdirAll(filepath.Join(filepath.Join(dir, copyFile(version)), "x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s := openTest(t, dir, 3)
	if got := s.Warnings(); len(got) != 1 || !strings.Contains(got[0], "old copies") {
		t.Errorf("warnings: %q", got)
	}
}

// A database with a damaged page, which the start alone does not read, is not migrated.
func TestDamagedDatabaseIsNotMigrated(t *testing.T) {
	dir := t.TempDir()
	closeTest(t, openTest(t, dir, 2))
	path := filepath.Join(dir, databaseFile)
	content := readFile(t, path)
	copy(content[len(content)-4096:], make([]byte, 4096))
	writeFile(t, path, content)
	if _, err := open(t.Context(), dir, testMigrations(3)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("damaged page: %v", err)
	}
	if exists(t, filepath.Join(dir, copyFile(2))) || exists(t, filepath.Join(dir, copyFile(2))+tmpSuffix) {
		t.Error("a damaged copy was left")
	}
	closeTest(t, openTest(t, dir, 2)) // still at the version before
}

func TestMigrationWithoutCopyIsRefused(t *testing.T) {
	dir := t.TempDir()
	closeTest(t, openTest(t, dir, 2))
	// Nothing can take the name of the copy.
	if err := os.MkdirAll(filepath.Join(filepath.Join(dir, copyFile(2)), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t.Context(), dir, testMigrations(3)); !errors.Is(err, ErrIO) {
		t.Errorf("migration without a copy: %v", err)
	}
	if got := queryInt(t, openTest(t, dir, 2), "SELECT count(*) FROM item"); got != 2000 {
		t.Errorf("%d rows", got)
	}
}

// checkInterrupted opens the folder that a migration from version 2 to 3 left when its
// process was killed: first as it is, with the program of the version before or the new one
// (whichever the database allows), then migrating again. It returns the version found.
func checkInterrupted(t *testing.T, dir string, id ServerID) int {
	t.Helper()
	version := 2
	s, err := open(t.Context(), dir, testMigrations(2))
	if errors.Is(err, ErrNewerSchema) {
		version = 3
		s, err = open(t.Context(), dir, testMigrations(3))
	}
	if err != nil {
		t.Fatalf("after the interruption: %v", err)
	}
	sum := "SELECT sum(length(value)) FROM item"
	if version == 3 {
		sum = "SELECT sum(size) FROM item"
	}
	const total = 2000*6 + 9 + 90*2 + 900*3 + 1001*4 // 'value ' and the number
	if got := queryInt(t, s, sum); got != total || s.ServerID() != id {
		t.Errorf("version %d: data %d, want %d; identity %v, want %v", version, got, total, s.ServerID(), id)
	}
	if got := (pool{s.reader}).run(t, "PRAGMA integrity_check"); got != "ok" {
		t.Errorf("version %d: %s", version, got)
	}
	closeTest(t, s)

	s = openTest(t, dir, 3)
	if got := queryInt(t, s, "SELECT sum(size) FROM item"); got != total {
		t.Errorf("after migrating again: data %d, want %d", got, total)
	}
	closeTest(t, s)
	entries, err := filepath.Glob(filepath.Join(dir, "*"+tmpSuffix+"*"))
	if err != nil || len(entries) > 0 {
		t.Errorf("left behind: %v %v", entries, err)
	}
	return version
}

// Criterion of the task: a migration interrupted at any point leaves a usable database. The
// process is killed between all the statements of a migration, and then at a random moment of
// each part of the whole start: copy, migration, commit and close. TestTornLog has the rest.
func TestInterruptedMigration(t *testing.T) {
	base := t.TempDir()
	s := openTest(t, base, 2)
	id := s.ServerID()
	closeTest(t, s)

	const pointsOfMigration3 = 5
	for point := 1; point <= pointsOfMigration3; point++ {
		dir := copyFiles(t, base)
		if out, err := childCommand(t, "migrate", dir, point).CombinedOutput(); err == nil ||
			!strings.Contains(err.Error(), "killed") {
			t.Fatalf("point %d: the process was not killed: %v %s", point, err, out)
		}
		if version := checkInterrupted(t, dir, id); version != 2 {
			t.Errorf("point %d: the version is %d before the commit", point, version)
		}
	}

	start := time.Now()
	if out, err := childCommand(t, "migrate", copyFiles(t, base), 0).CombinedOutput(); err != nil {
		t.Fatalf("migration without interruption: %v %s", err, out)
	}
	whole := time.Since(start)
	t.Logf("the whole process takes %v", whole)
	random := sequence{seed: newSeed(t)}
	found := map[int]int{}
	const parts = 12
	for part := range parts {
		dir := copyFiles(t, base)
		cmd := childCommand(t, "migrate", dir, 0)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(whole*time.Duration(part)/parts + time.Duration(random.below(int(whole)/parts)))
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		found[checkInterrupted(t, dir, id)]++
	}
	t.Logf("killed before the commit: %d; after: %d", found[2], found[3])
}

// A power failure may keep only part of what was being written to the log. Whatever the part, the
// migration is there whole, with its version, or not at all: with one and not the other, the next
// start would apply it again.
func TestTornLog(t *testing.T) {
	base := t.TempDir()
	s := openTest(t, base, 2)
	id := s.ServerID()
	closeTest(t, s)

	s = openTest(t, base, 3)
	torn := copyFiles(t, base) // with the store open: the log holds the migration
	closeTest(t, s)
	log := readFile(t, filepath.Join(torn, databaseFile+"-wal"))
	// The format of the log is in https://sqlite.org/fileformat2.html#walformat.
	const header, frame = 32, 24 + 4096
	frames := (len(log) - header) / frame
	if frames < 2 || len(log) != header+frames*frame {
		t.Fatalf("log of %d bytes", len(log))
	}
	if err := os.Remove(filepath.Join(torn, databaseFile+"-shm")); err != nil {
		t.Fatal(err)
	}
	random := sequence{seed: newSeed(t)}
	t.Logf("%d frames", frames)
	for kept := range frames + 1 {
		size, want := header+kept*frame, 3
		if kept < frames {
			size += random.below(frame) // and part of the next one
			want = 2
		}
		dir := copyFiles(t, torn)
		writeFile(t, filepath.Join(dir, databaseFile+"-wal"), log[:size])
		if version := checkInterrupted(t, dir, id); version != want {
			t.Errorf("%d frames of %d: version %d, want %d", kept, frames, version, want)
		}
	}
}

// Reopening a database that is already at the latest schema version still rotates excess copies
// below current (closing the crash window between the last migration commit and rotateCopies).
func TestRotateExcessCopiesOnOpen(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	closeTest(t, s)

	migrations, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	current := len(migrations)
	if current < 5 {
		t.Fatalf("expected at least 5 migrations, got %d", current)
	}

	// Place 4 copies below current (schema-1..schema-4) plus one at/above current.
	for _, v := range []int{1, 2, 3, 4, current, current + 1} {
		writeFile(t, filepath.Join(dir, copyFile(v)), []byte("copy"))
	}

	s, err = Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Warnings()) != 0 {
		t.Errorf("unexpected warnings: %q", s.Warnings())
	}
	closeTest(t, s)

	// Only the two highest copies below current (3 and 4) stay; 1 and 2 are removed; >= current untouched.
	for v, want := range map[int]bool{
		1:           false,
		2:           false,
		3:           true,
		4:           true,
		current:     true,
		current + 1: true,
	} {
		if got := exists(t, filepath.Join(dir, copyFile(v))); got != want {
			t.Errorf("%s exists = %v, want %v", copyFile(v), got, want)
		}
	}

	// An unremovable excess copy warns without refusing to open.
	if err := os.MkdirAll(filepath.Join(dir, copyFile(1), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	s, err = Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Warnings(); len(got) != 1 || !strings.Contains(got[0], "old copies") {
		t.Errorf("warnings = %q, want old copies warning", got)
	}
	closeTest(t, s)
}

// Migration 0005 preserves server identity and key_check, marks existing databases with data as
// first_copy_done = 1, and leaves empty databases at first_copy_done = 0 and group_id = NULL.
func TestMigration0005SyncState(t *testing.T) {
	all, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	schema4 := all[:4]

	t.Run("existing database with data", func(t *testing.T) {
		dir := t.TempDir()
		s, err := open(t.Context(), dir, schema4)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.loadZones(t.Context()); err != nil {
			t.Fatal(err)
		}
		id := s.ServerID()
		if _, err := s.Commit(t.Context(), Edit{
			Author: "admin",
			Source: SourceCLI,
			Items:  newZone(testZone),
		}); err != nil {
			t.Fatal(err)
		}
		closeTest(t, s)

		upgraded, err := Open(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer closeTest(t, upgraded)
		if upgraded.ServerID() != id {
			t.Errorf("ServerID changed: got %s, want %s", upgraded.ServerID(), id)
		}
		if gid, ok := upgraded.GroupID(); ok || gid != nil {
			t.Errorf("GroupID = (%x, %v), want (nil, false)", gid, ok)
		}
		if !upgraded.FirstCopyDone() {
			t.Error("FirstCopyDone() = false for migrated database with existing data, want true")
		}
	})

	t.Run("empty schema 4 database", func(t *testing.T) {
		dir := t.TempDir()
		s, err := open(t.Context(), dir, schema4)
		if err != nil {
			t.Fatal(err)
		}
		id := s.ServerID()
		closeTest(t, s)

		upgraded, err := Open(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer closeTest(t, upgraded)
		if upgraded.ServerID() != id {
			t.Errorf("ServerID changed: got %s, want %s", upgraded.ServerID(), id)
		}
		if gid, ok := upgraded.GroupID(); ok || gid != nil {
			t.Errorf("GroupID = (%x, %v), want (nil, false)", gid, ok)
		}
		if upgraded.FirstCopyDone() {
			t.Error("FirstCopyDone() = true for empty migrated database, want false")
		}
	})
}

// Migration 0008 moves legacy ZoneData.RRsetMeta entries from KindZone into rrset.meta
// (including RRsets whose version is newer than KindZone) and strips "rrset_meta" from KindZone
// while preserving all other KindZone options.
func TestMigration0008RRsetMeta(t *testing.T) {
	ctx := t.Context()
	all, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 8 {
		t.Fatalf("expected at least 8 migrations, got %d", len(all))
	}
	schema7 := all[:7]

	dir := t.TempDir()
	s7, err := open(ctx, dir, schema7)
	if err != nil {
		t.Fatal(err)
	}
	if err := s7.loadSyncState(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s7.loadZones(ctx); err != nil {
		t.Fatal(err)
	}

	z := name("mig.example.")
	soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, z)
	ns, _ := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1.mig.example."}, z)
	disName := name("dis.mig.example.")
	disA, _ := dns.ParseRRset(disName, dns.TypeA, 300, []string{"192.0.2.1"}, z)
	lbName := name("lb.mig.example.")
	lbA, _ := dns.ParseRRset(lbName, dns.TypeA, 300, []string{"192.0.2.2", "192.0.2.3"}, z)
	expName := name("exp.mig.example.")
	expA, _ := dns.ParseRRset(expName, dns.TypeA, 60, []string{"192.0.2.4"}, z)
	svcName := name("svc.mig.example.")
	svcHTTPS, _ := dns.ParseRRset(svcName, dns.TypeHTTPS, 300, []string{`1 . alpn="h2"`}, z)
	laterName := name("later.mig.example.")
	laterA1, _ := dns.ParseRRset(laterName, dns.TypeA, 300, []string{"192.0.2.5"}, z)
	laterA2, _ := dns.ParseRRset(laterName, dns.TypeA, 300, []string{"192.0.2.6"}, z)
	// RFC 2317 label with '/' and escaped dot label in legacy key (with mixed case).
	slashName := name("0/25.mig.example.")
	slashCNAME, _ := dns.ParseRRset(slashName, dns.TypeCNAME, 300, []string{"target.mig.example."}, z)
	escName := name(`a\.b.mig.example.`)
	escTXT, _ := dns.ParseRRset(escName, dns.TypeTXT, 300, []string{`"escaped"`}, z)

	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	legacyZD := ZoneData{
		ECSEnabled: true,
		RRsetMeta: map[string]RRsetMeta{
			RRsetMetaKey(disName, dns.TypeA):                   {Disabled: true, Comment: "legacy-off"},
			RRsetMetaKey(lbName, dns.TypeA):                    {Comment: "legacy-lb", Weights: []uint32{2, 8}},
			RRsetMetaKey(expName, dns.TypeA):                   {ExpiresAt: &past},
			RRsetMetaKey(svcName, dns.TypeHTTPS):               {AutoHints: true},
			RRsetMetaKey(laterName, dns.TypeA):                 {Disabled: true, Comment: "edited-later"},
			"0/25.MIG.EXAMPLE./CNAME":                          {Disabled: true, Comment: "rfc2317-slash"},
			`A\.B.MIG.EXAMPLE./TXT`:                            {Comment: "escaped-upper"},
			RRsetMetaKey(name("gone.mig.example."), dns.TypeA): {Comment: "orphan"},
		},
	}
	res1, err := s7.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(z), Value: Value{Data: EncodeZoneData(legacyZD)}},
			{Key: RRsetKey(z, z, dns.TypeSOA), Value: Value{RRset: &soa}},
			{Key: RRsetKey(z, z, dns.TypeNS), Value: Value{RRset: &ns}},
			{Key: RRsetKey(z, disName, dns.TypeA), Value: Value{RRset: &disA}},
			{Key: RRsetKey(z, lbName, dns.TypeA), Value: Value{RRset: &lbA}},
			{Key: RRsetKey(z, expName, dns.TypeA), Value: Value{RRset: &expA}},
			{Key: RRsetKey(z, svcName, dns.TypeHTTPS), Value: Value{RRset: &svcHTTPS}},
			{Key: RRsetKey(z, laterName, dns.TypeA), Value: Value{RRset: &laterA1}},
			{Key: RRsetKey(z, slashName, dns.TypeCNAME), Value: Value{RRset: &slashCNAME}},
			{Key: RRsetKey(z, escName, dns.TypeTXT), Value: Value{RRset: &escTXT}},
		},
	})
	if err != nil {
		t.Fatalf("schema 7 seed commit: %v", err)
	}
	// Simulate 0.13 editing an RRset IP later without touching KindZone (rrset.version > zone.version).
	if _, err := s7.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items:  []EditItem{{Key: RRsetKey(z, laterName, dns.TypeA), Base: res1.Version, Value: Value{RRset: &laterA2}}},
	}); err != nil {
		t.Fatalf("schema 7 second edit: %v", err)
	}
	closeTest(t, s7)

	// Upgrade to schema 8 via Open.
	s8, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("upgrade to schema 8: %v", err)
	}
	defer closeTest(t, s8)

	// KindZone must retain ECSEnabled=true and have "rrset_meta" stripped.
	zItem, err := s8.Item(ctx, ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(zItem.Value.Data), "rrset_meta") {
		t.Fatalf("KindZone still contains rrset_meta after migration 0008: %s", zItem.Value.Data)
	}
	if !ParseZoneData(zItem.Value.Data).ECSEnabled {
		t.Fatalf("KindZone lost ecs_enabled during migration 0008: %s", zItem.Value.Data)
	}
	zVerAfterMig := zItem.Version

	// Verify all migrated RRset metadata rows.
	disGot, err := s8.Item(ctx, RRsetKey(z, disName, dns.TypeA))
	if err != nil || disGot.Value.Meta == nil || !disGot.Value.Meta.Disabled || disGot.Value.Meta.Comment != "legacy-off" {
		t.Fatalf("migrated dis meta = %+v, err=%v", disGot.Value.Meta, err)
	}
	laterGot, err := s8.Item(ctx, RRsetKey(z, laterName, dns.TypeA))
	if err != nil || laterGot.Value.Meta == nil || !laterGot.Value.Meta.Disabled || laterGot.Value.Meta.Comment != "edited-later" {
		t.Fatalf("migrated later meta = %+v, err=%v", laterGot.Value.Meta, err)
	}
	lbGot, err := s8.Item(ctx, RRsetKey(z, lbName, dns.TypeA))
	if err != nil || lbGot.Value.Meta == nil || lbGot.Value.Meta.Comment != "legacy-lb" || !slices.Equal(lbGot.Value.Meta.Weights, []uint32{2, 8}) {
		t.Fatalf("migrated lb meta = %+v, err=%v", lbGot.Value.Meta, err)
	}
	svcGot, err := s8.Item(ctx, RRsetKey(z, svcName, dns.TypeHTTPS))
	if err != nil || svcGot.Value.Meta == nil || !svcGot.Value.Meta.AutoHints {
		t.Fatalf("migrated svc meta = %+v, err=%v", svcGot.Value.Meta, err)
	}
	slashGot, err := s8.Item(ctx, RRsetKey(z, slashName, dns.TypeCNAME))
	if err != nil || slashGot.Value.Meta == nil || !slashGot.Value.Meta.Disabled || slashGot.Value.Meta.Comment != "rfc2317-slash" {
		t.Fatalf("migrated RFC 2317 slash meta = %+v, err=%v", slashGot.Value.Meta, err)
	}
	escGot, err := s8.Item(ctx, RRsetKey(z, escName, dns.TypeTXT))
	if err != nil || escGot.Value.Meta == nil || escGot.Value.Meta.Comment != "escaped-upper" {
		t.Fatalf("migrated escaped/uppercase meta = %+v, err=%v", escGot.Value.Meta, err)
	}

	// Verify served zone behavior: disabled sets excluded, weighted pool compiled.
	servedZ := s8.Zones().Find(z, dns.TypeA)
	if servedZ.Lookup(disName, dns.TypeA).Kind != dns.NoName || servedZ.Lookup(laterName, dns.TypeA).Kind != dns.NoName ||
		servedZ.Lookup(slashName, dns.TypeCNAME).Kind != dns.NoName {
		t.Fatal("migrated disabled RRsets leaked into DNS answers")
	}
	snap := s8.ServedSnapshot()
	if pool := snap.WeightedPool(servedZ, lbName, dns.TypeA); pool == nil || pool.TotalWeight() != 10 {
		t.Fatalf("migrated WeightedPool = %v, want total weight 10", pool)
	}

	// PurgeExpiredRRsets must purge exp without touching KindZone.Version.
	purged, err := s8.PurgeExpiredRRsets(ctx, time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC))
	if err != nil || purged != 1 {
		t.Fatalf("PurgeExpiredRRsets after migration: purged=%d err=%v", purged, err)
	}
	if _, err := s8.Item(ctx, RRsetKey(z, expName, dns.TypeA)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired RRset still present after purge: %v", err)
	}
	if zNow, _ := s8.Item(ctx, ZoneKey(z)); zNow.Version != zVerAfterMig {
		t.Fatal("PurgeExpiredRRsets unexpectedly changed KindZone.Version after migration 0008")
	}
}

// Migration 0009 extends local_secondary_rrset primary key to (zone, owner, rrtype, covered_type),
// splits legacy collapsed RRSIG rows per covered RRtype with recovered TTLs, and loads signed
// secondary zones with a *dnssec.PresignedZone attachment upon reopen.
func TestMigration0009SecondaryRRSIG(t *testing.T) {
	ctx := t.Context()
	all, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 9 {
		t.Fatalf("expected at least 9 migrations, got %d", len(all))
	}
	schema8 := all[:8]

	dir := t.TempDir()
	s8, err := open(ctx, dir, schema8)
	if err != nil {
		t.Fatal(err)
	}
	if err := s8.loadSyncState(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s8.loadZones(ctx); err != nil {
		t.Fatal(err)
	}

	z := name("sec-mig.example.")
	zd := ZoneData{
		Kind: ZoneKindSecondary,
		Transfer: &ZoneTransferConfig{
			Primaries: []PrimaryEndpoint{{Address: "192.0.2.10", Port: 53, Transport: "tcp"}},
		},
	}
	if _, err := s8.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items:  []EditItem{{Key: ZoneKey(z), Value: Value{Data: EncodeZoneData(zd)}}},
	}); err != nil {
		t.Fatalf("create secondary zone in schema 8: %v", err)
	}

	makeFakeRRSIG := func(covered dns.Type, origTTL uint32, tag uint16) []byte {
		var rd []byte
		rd = binary.BigEndian.AppendUint16(rd, uint16(covered))
		rd = append(rd, 13, byte(z.NumLabels()&0xff))
		rd = binary.BigEndian.AppendUint32(rd, origTTL)
		rd = binary.BigEndian.AppendUint32(rd, 1800000000)
		rd = binary.BigEndian.AppendUint32(rd, 1700000000)
		rd = binary.BigEndian.AppendUint16(rd, tag)
		rd = z.AppendWire(rd)
		rd = append(rd, make([]byte, 64)...)
		return rd
	}

	soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1 admin 42 3600 600 86400 300"}, z)
	ns, _ := dns.ParseRRset(z, dns.TypeNS, 7200, []string{"ns1.sec-mig.example."}, z)
	apexA, _ := dns.ParseRRset(z, dns.TypeA, 300, []string{"192.0.2.1"}, z)
	singleName := name("single.sec-mig.example.")
	singleA, _ := dns.ParseRRset(singleName, dns.TypeA, 120, []string{"192.0.2.2"}, z)
	nsecApex, _ := dns.ParseRRset(z, dns.TypeNSEC, 300, []string{"single.sec-mig.example. A NS SOA RRSIG NSEC"}, z)

	mustJSON := func(data [][]byte) []byte {
		b, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// Seed legacy schema 8 local_secondary_state and collapsed local_secondary_rrset rows.
	err = s8.write(ctx, func(t *txn) error {
		if err := saveLocalSecondaryStateTx(t, SecondaryState{
			Zone: z, Serial: 42, State: "active",
			ExpireAt: time.Now().UTC().Add(24 * time.Hour),
		}); err != nil {
			return err
		}
		insertLegacy := func(owner dns.Name, typ dns.Type, ttl uint32, data [][]byte) error {
			_, err := t.exec(`
				INSERT INTO local_secondary_rrset (zone, owner, rrtype, ttl, rdata)
				VALUES (?, ?, ?, ?, ?)
			`, nameKey(z), []byte(owner.Lower().String()), int64(typ), int64(ttl), mustJSON(data))
			return err
		}
		for _, rrs := range []dns.RRset{soa, ns, apexA, singleA, nsecApex} {
			raw := rawOf(&rrs)
			if err := insertLegacy(rrs.Name, rrs.Type, raw.TTL, raw.Data); err != nil {
				return err
			}
		}
		// Collapsed legacy apex RRSIG row mixing SOA (3600), A (300), NSEC (300), and TXT (no sibling, origTTL=600) under TTL 3600!
		collapsed := [][]byte{
			makeFakeRRSIG(dns.TypeSOA, 3600, 1001),
			makeFakeRRSIG(dns.TypeA, 300, 1001),
			makeFakeRRSIG(dns.TypeNSEC, 300, 1001),
			makeFakeRRSIG(dns.TypeTXT, 600, 1001),
		}
		if err := insertLegacy(z, dns.TypeRRSIG, 3600, collapsed); err != nil {
			return err
		}
		// Single-covered-type legacy RRSIG row with custom wire TTL 120 (< origTTL 300): must keep 120!
		if err := insertLegacy(singleName, dns.TypeRRSIG, 120, [][]byte{makeFakeRRSIG(dns.TypeA, 300, 1001)}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed schema 8 secondary rows: %v", err)
	}
	closeTest(t, s8)

	// Upgrade to schema 9 via Open.
	s9, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("upgrade to schema 9: %v", err)
	}
	defer closeTest(t, s9)

	sets, err := s9.SecondaryRRsets(ctx, z)
	if err != nil {
		t.Fatalf("SecondaryRRsets after migration 0009: %v", err)
	}
	type sigKey struct {
		owner   string
		covered dns.Type
	}
	gotTTLs := map[sigKey]uint32{}
	for _, s := range sets {
		if s.Type != dns.TypeRRSIG {
			continue
		}
		for r := range s.Records() {
			cov := dns.Type(binary.BigEndian.Uint16(r.Data[:2]))
			gotTTLs[sigKey{s.Name.Lower().String(), cov}] = s.TTL
		}
	}
	wantTTLs := map[sigKey]uint32{
		{z.String(), dns.TypeSOA}:        3600,
		{z.String(), dns.TypeA}:          300,
		{z.String(), dns.TypeNSEC}:       300,
		{z.String(), dns.TypeTXT}:        600,
		{singleName.String(), dns.TypeA}: 120,
	}
	for k, want := range wantTTLs {
		if got, ok := gotTTLs[k]; !ok || got != want {
			t.Errorf("migrated RRSIG TTL for %+v = (%d, %v), want %d", k, got, ok, want)
		}
	}

	// Served secondary zone must have *dnssec.PresignedZone attached immediately after reopen.
	served := s9.Zones().Find(z, dns.TypeA)
	if served == nil {
		t.Fatal("migrated secondary zone not served")
	}
	pz, ok := served.Attached().(*dnssec.PresignedZone)
	if !ok || pz == nil || !pz.HasChain() || pz.Denial() != dnssec.NSEC {
		t.Fatalf("migrated secondary zone attachment = %T, want NSEC *dnssec.PresignedZone", served.Attached())
	}

	// Verify SaveSecondaryZone also handles a mixed RRSIG RRset safely and persists split rows.
	mixedRRSIG, err := dns.NewRRset(z, dns.TypeRRSIG, 450, [][]byte{
		makeFakeRRSIG(dns.TypeSOA, 3600, 1002),
		makeFakeRRSIG(dns.TypeA, 300, 1002),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s9.SaveSecondaryZone(ctx, SecondaryState{
		Zone: z, Serial: 43, State: "active",
		ExpireAt: time.Now().UTC().Add(24 * time.Hour),
	}, []dns.RRset{soa, ns, apexA, nsecApex, mixedRRSIG}); err != nil {
		t.Fatalf("SaveSecondaryZone with mixed RRSIG: %v", err)
	}
	afterSave, err := s9.SecondaryRRsets(ctx, z)
	if err != nil {
		t.Fatal(err)
	}
	rrsigRows := 0
	for _, s := range afterSave {
		if s.Type == dns.TypeRRSIG {
			rrsigRows++
		}
	}
	if rrsigRows != 2 {
		t.Fatalf("expected 2 split RRSIG rows after SaveSecondaryZone, got %d", rrsigRows)
	}
}
