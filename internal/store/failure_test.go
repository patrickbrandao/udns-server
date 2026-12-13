package store

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// pool runs a query of one value on one of the pools of a store.
type pool struct{ db *sql.DB }

func (p pool) run(t *testing.T, query string) (value string) {
	t.Helper()
	if err := p.db.QueryRowContext(t.Context(), query).Scan(&value); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return value
}

// A second process is refused while the first one lives, and only then: the lock goes with
// the process, however it ends, and leaves nothing to clean.
func TestSecondProcess(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for round := range 3 {
		holder := childCommand(t, "hold", dir, 0)
		out, err := holder.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := holder.Start(); err != nil {
			t.Fatal(err)
		}
		if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "open\n" {
			t.Fatalf("round %d: the first process did not open the store: %q %v", round, line, err)
		}
		for _, path := range []string{dir, link} {
			if _, err := Open(t.Context(), path); !errors.Is(err, ErrInUse) {
				t.Errorf("round %d: second process on %s: %v", round, path, err)
			}
		}
		if err := holder.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = holder.Wait()
		s, err := Open(t.Context(), dir)
		if err != nil {
			t.Fatalf("round %d: after SIGKILL: %v", round, err)
		}
		closeTest(t, s)
	}
}

func TestDiskFull(t *testing.T) {
	s := openTest(t, t.TempDir(), 2)
	before := queryInt(t, s, "SELECT count(*) FROM item")
	// SQLite answers the same code when the disk is full and when the file reaches a limit.
	// The limit belongs to the only writing connection.
	pages := pool{s.writer}.run(t, "PRAGMA page_count")
	pool{s.writer}.run(t, "PRAGMA max_page_count = "+pages)
	fill := func(tx *txn) error {
		for range 1000 {
			if _, err := tx.exec("INSERT INTO item (value) VALUES (hex(randomblob(2000)))"); err != nil {
				return err
			}
		}
		return nil
	}
	for range 3 {
		if err := s.update(t.Context(), fill); !errors.Is(err, ErrFull) {
			t.Fatalf("full database: %v", err)
		}
	}
	// A function that insists after the error gets nothing written outside the transaction.
	err := s.update(t.Context(), func(tx *txn) error {
		_ = fill(tx)
		_, _ = tx.exec("DELETE FROM item")
		return nil
	})
	if !errors.Is(err, ErrFull) {
		t.Errorf("error ignored by the function: %v", err)
	}
	if got := queryInt(t, s, "SELECT count(*) FROM item"); got != before {
		t.Errorf("%d rows after the failures, want %d", got, before)
	}
	// Space is back: the store works again without a restart.
	pool{s.writer}.run(t, "PRAGMA max_page_count = 1000000")
	if err := s.update(t.Context(), fill); err != nil {
		t.Errorf("after there is space again: %v", err)
	}
}

// limitedChild opens the store with a limit on the size of each file of the process, so that
// the system refuses the writes past it, and reports how the writes ended.
func limitedChild() error {
	s, err := open(context.Background(), ".", testMigrations(2))
	if err != nil {
		return err
	}
	const limit = 1 << 20
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
		return err
	}
	confirmed := 0
	for {
		err = s.update(context.Background(), func(tx *txn) error {
			_, err := tx.exec("INSERT INTO item (value) VALUES (hex(randomblob(20000)))")
			return err
		})
		if err != nil {
			break
		}
		if confirmed++; confirmed > 1000 {
			return errors.New("the limit did not stop the writes")
		}
	}
	if !errors.Is(err, ErrIO) || !errors.Is(err, ErrCommitUnknown) || errors.Is(err, ErrWritesStopped) {
		return fmt.Errorf("commit refused by the system: %w", err)
	}
	if err := checkStopped(context.Background(), s); err != nil {
		return err
	}
	var rows int
	if err := s.view(context.Background(), func(tx *txn) error {
		_, err := tx.get("SELECT count(*) FROM item WHERE id > 2000", nil, &rows)
		return err
	}); err != nil {
		return fmt.Errorf("read after the failure: %w", err)
	}
	if rows != confirmed || confirmed == 0 {
		return fmt.Errorf("%d rows, %d confirmed", rows, confirmed)
	}
	fmt.Println("confirmed", confirmed)
	return nil // without closing, as a process that dies
}

// checkStopped returns an error unless the store refuses every write and says so.
func checkStopped(ctx context.Context, s *Store) error {
	for range 2 {
		err := s.update(ctx, func(*txn) error { return errors.New("the function ran") })
		if !errors.Is(err, ErrWritesStopped) || errors.Is(err, ErrCommitUnknown) {
			return fmt.Errorf("write after a commit of unknown result: %w", err)
		}
		if state := s.WritesStopped(); state == nil || state.Error() != err.Error() {
			return fmt.Errorf("state of the store: %w, want %w", state, err)
		}
	}
	return nil
}

// A failure with a known result does not stop the writes.
func TestCommitRefusedByConstraint(t *testing.T) {
	s := openTest(t, t.TempDir(), 2)
	mustExec(t, s, "CREATE TABLE part (item INTEGER REFERENCES item (id) DEFERRABLE INITIALLY DEFERRED) STRICT")
	err := s.update(t.Context(), func(tx *txn) error {
		_, err := tx.exec("INSERT INTO part VALUES (-1)") // checked at the commit only
		if err != nil {
			t.Errorf("before the commit: %v", err)
		}
		return err
	})
	if err == nil || errors.Is(err, ErrCommitUnknown) || s.WritesStopped() != nil {
		t.Errorf("commit of an invalid reference: %v; state: %v", err, s.WritesStopped())
	}
	mustExec(t, s, "INSERT INTO part VALUES (1)")
	if got := queryInt(t, s, "SELECT count(*) FROM part"); got != 1 {
		t.Errorf("%d rows, want 1", got)
	}
}

func TestWriteErrorOfTheSystem(t *testing.T) {
	dir := t.TempDir()
	out, err := childCommand(t, "limited", dir, 0).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var confirmed int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(out)), "confirmed %d", &confirmed); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	s := openTest(t, dir, 2)
	if got := queryInt(t, s, "SELECT count(*) FROM item WHERE id > 2000"); got != confirmed {
		t.Errorf("%d rows after the restart, %d confirmed", got, confirmed)
	}
}

// explainChild opens stores where each file may have one byte less than the index of the log, so that
// the system refuses to SQLite, and to the store, only the end of that index. It prints the name of the
// file that the store tried to write.
func explainChild() error {
	const limit = 32<<10 - 1
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
		return err
	}
	// What is wrong with these is known without a test write: SQLite found the damage, and the store the link.
	for _, dir := range []string{"damaged", "link"} {
		if _, err := open(context.Background(), dir, testMigrations(2)); err == nil || errors.Is(err, syscall.EFBIG) {
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	_, first := open(context.Background(), "crashed", testMigrations(2))
	var refused *fs.PathError
	if !errors.Is(first, ErrIO) || !errors.Is(first, syscall.EFBIG) || !errors.As(first, &refused) {
		return fmt.Errorf("no room for the index of the log: %w", first)
	}
	// A file that was there with that name is not the cause, and stays.
	name := filepath.Base(refused.Path)
	if err := os.WriteFile(filepath.Join("taken", name), []byte("mine"), fileMode); err != nil {
		return err
	}
	d, err := openFolder("taken")
	if err != nil {
		return err
	}
	if err := d.explain(first); err != first { //nolint:errorlint // the very same error is expected
		return fmt.Errorf("name already taken: %w", err)
	}
	if content, err := os.ReadFile(filepath.Join("taken", name)); err != nil || string(content) != "mine" {
		return fmt.Errorf("the file that was there has %q: %w", content, err)
	}
	fmt.Println(name)
	return d.close()
}

// The system, and not the test, refuses the write that explains why the store did not open. The file of
// that write does not stay; if the process dies before removing it, the next start does.
func TestExplain(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, filepath.Join(dir, "data"), 2)
	crashed := filepath.Join(dir, "crashed")
	if err := os.Rename(copyFiles(t, s.dir.path, shmFile), crashed); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"damaged", "link", "taken"} {
		if err := os.Mkdir(filepath.Join(dir, name), dirMode); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, "damaged", databaseFile), randomBytes(8192))
	if err := os.Symlink("other.db", filepath.Join(dir, "link", databaseFile)); err != nil {
		t.Fatal(err)
	}
	before := folderText(t, crashed)
	out, err := childCommand(t, "explain", dir, 0).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := folderText(t, crashed); got != before {
		t.Errorf("the folder changed:\n%s\nwas\n%s", got, before)
	}
	name, _, _ := strings.Cut(string(out), "\n")
	leftover := filepath.Join(crashed, name)
	writeFile(t, leftover, []byte("x"))
	openTest(t, crashed, 2)
	if exists(t, leftover) {
		t.Errorf("%s is still there after a start", leftover)
	}
}

func TestErrorKinds(t *testing.T) {
	if dbError("x", nil) != nil || fileError("x", nil) != nil {
		t.Error("an error out of nothing")
	}
	if err := fileError("x", &os.PathError{Op: "write", Path: "p", Err: syscall.ENOSPC}); !errors.Is(err, ErrFull) {
		t.Errorf("no space: %v", err)
	}
	if err := fileError("x", syscall.EACCES); !errors.Is(err, ErrIO) || !errors.Is(err, os.ErrPermission) {
		t.Errorf("no permission: %v", err)
	}
	// An error of the query itself is of no kind: it is a defect of the program.
	s := openTest(t, t.TempDir(), 1)
	err := s.view(t.Context(), func(tx *txn) error {
		_, err := tx.get("SELECT nothing", nil, new(int))
		return err
	})
	if err == nil || errors.Is(err, ErrIO) || errors.Is(err, ErrCorrupt) || errors.Is(err, ErrFull) {
		t.Errorf("invalid query: %v", err)
	}
}

func TestFileFailures(t *testing.T) {
	d, err := openFolder(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"syncFile": d.syncFile("missing"),
		"create":   d.create("missing/x", nil),
		"replace":  d.replace("missing", "x"),
		"remove":   d.remove("missing"),
	} {
		if !errors.Is(err, ErrIO) || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := d.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.list(); !errors.Is(err, ErrIO) {
		t.Errorf("list of a closed folder: %v", err)
	}
	if _, err := d.createMasterKey(); !errors.Is(err, ErrIO) {
		t.Errorf("key in a closed folder: %v", err)
	}
	if _, _, err := d.readMasterKey(); !errors.Is(err, ErrIO) {
		t.Errorf("key of a closed folder: %v", err)
	}
	if err := flock(d.lock); err == nil {
		t.Error("lock of a closed file")
	}
}
