package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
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

	// The program of the version before refuses the database and opens the copy, as the
	// operator does to go back (D-0043).
	_, err := open(t.Context(), dir, testMigrations(2))
	if !errors.Is(err, ErrNewerSchema) || !strings.Contains(err.Error(), databaseFile+".schema-2") {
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
