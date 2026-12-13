package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sqlite3 "modernc.org/sqlite/lib"
)

func TestOpenNewAndReopen(t *testing.T) {
	// A name that a URI would read otherwise, in a folder that does not exist yet.
	dir := filepath.Join(t.TempDir(), "a b?mode=ro#x%20&é", "data")
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	id := s.ServerID()
	if id == 0 || len(id.String()) != 16 {
		t.Errorf("identity %q", id)
	}
	if len(s.Warnings()) != 0 {
		t.Errorf("warnings on a new server: %q", s.Warnings())
	}
	for _, name := range []string{databaseFile, databaseFile + "-wal", databaseFile + "-shm", masterKeyFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Error(err)
		} else if info.Mode() != 0o600 {
			t.Errorf("%s has mode %v", name, info.Mode())
		}
	}
	key := readFile(t, filepath.Join(dir, masterKeyFile))
	closeTest(t, s)
	closeTest(t, s) // does nothing
	if exists(t, filepath.Join(dir, databaseFile+"-wal")) {
		t.Error("the write-ahead log is still there after a clean close")
	}

	s, err = Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, s)
	if s.ServerID() != id {
		t.Errorf("identity changed from %v to %v", id, s.ServerID())
	}
	if string(readFile(t, filepath.Join(dir, masterKeyFile))) != string(key) {
		t.Error("the master key changed")
	}

	other, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, other)
	if other.ServerID() == id {
		t.Error("two servers have the same identity")
	}
}

// A confirmed transaction survives a power failure only with both settings (specs/007).
func TestDurableSettings(t *testing.T) {
	s := openTest(t, t.TempDir(), 1)
	for name, db := range map[string]interface {
		run(*testing.T, string) string
	}{"writer": pool{s.writer}, "reader": pool{s.reader}} {
		want := map[string]string{"journal_mode": "wal", "synchronous": "2", "foreign_keys": "1", "trusted_schema": "0"}
		want["query_only"] = map[string]string{"writer": "0", "reader": "1"}[name]
		for pragma, value := range want {
			if got := db.run(t, "PRAGMA "+pragma); got != value {
				t.Errorf("%s: %s = %s, want %s", name, pragma, got, value)
			}
		}
	}
}

// No connection can change the tables of SQLite itself, which would damage the database.
func TestDefensive(t *testing.T) {
	s := openTest(t, t.TempDir(), 1)
	for name, db := range map[string]*sql.DB{"writer": s.writer, "reader": s.reader} {
		conn, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(t.Context(), "PRAGMA writable_schema = ON"); err != nil {
			t.Fatal(err)
		}
		var on int
		if err := conn.QueryRowContext(t.Context(), "PRAGMA writable_schema").Scan(&on); err != nil || on != 0 {
			t.Errorf("%s: writable_schema = %d, %v", name, on, err)
		}
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	}
	err := s.update(t.Context(), func(tx *txn) error {
		_, err := tx.exec("DELETE FROM sqlite_schema")
		return err
	})
	if err == nil {
		t.Error("the schema was changed by hand")
	}
}

// Without the write-ahead log, readers would wait for the writer: the store does not start.
func TestRefusesOtherJournal(t *testing.T) {
	// SQLite answers with the mode in use, without an error, where it cannot use that log,
	// as in a file system without shared memory. A database in memory never can.
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := (&Store{writer: db}).useWAL(t.Context()); !errors.Is(err, ErrIO) || !strings.Contains(err.Error(), `"memory"`) {
		t.Errorf("journal in memory: %v", err)
	}
}

func TestOpenRefusesFolder(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	writeFile(t, file, nil)
	if _, err := Open(t.Context(), file); !errors.Is(err, ErrIO) {
		t.Errorf("data folder that is a file: %v", err)
	}

	// A link would lead to a database outside the folder that the lock protects.
	dir, target := t.TempDir(), filepath.Join(t.TempDir(), "other.db")
	writeFile(t, target, nil)
	if err := os.Symlink(target, filepath.Join(dir, databaseFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), dir); !errors.Is(err, ErrIO) || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("database that is a link: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Open(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled context: %v", err)
	}
}

func TestOpenRestrictsModes(t *testing.T) {
	dir := t.TempDir()
	closeTest(t, openTest(t, dir, 1))
	closeTest(t, openTest(t, dir, 2)) // makes a copy of version 1
	names := map[string]os.FileMode{databaseFile: 0o644, masterKeyFile: 0o640, copyFile(1): 0o755}
	for name, mode := range names {
		if err := os.Chmod(filepath.Join(dir, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	s := openTest(t, dir, 2)
	if got := s.Warnings(); len(got) != len(names) {
		t.Errorf("warnings: %q", got)
	}
	for name := range names {
		if !slices.ContainsFunc(s.Warnings(), func(w string) bool { return strings.HasPrefix(w, name+" could be read") }) {
			t.Errorf("no warning about %s: %q", name, s.Warnings())
		}
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Mode() != 0o600 {
			t.Errorf("%s: %v %v", name, info.Mode(), err)
		}
	}
}

func TestOpenNotOurDatabase(t *testing.T) {
	// Another program's database, with and without a version of its own.
	for _, pragma := range []string{"", "PRAGMA user_version = 1"} {
		dir := t.TempDir()
		path := filepath.Join(dir, databaseFile)
		writeFile(t, path, nil)
		db, err := openPool(path, 1, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(t.Context(), "CREATE TABLE x (a); "+pragma); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		before := readFile(t, path)
		if _, err := Open(t.Context(), dir); !errors.Is(err, ErrNotOurs) {
			t.Errorf("%q: %v", pragma, err)
		}
		if string(readFile(t, path)) != string(before) || exists(t, filepath.Join(dir, masterKeyFile)) {
			t.Errorf("%q: the folder changed", pragma)
		}
	}
}

func TestOpenDamagedDatabase(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, 2)
	closeTest(t, s)
	path := filepath.Join(dir, databaseFile)
	good := readFile(t, path)

	damages := map[string]func([]byte) []byte{
		"not a database": func(b []byte) []byte { return randomBytes(len(b)) },
		"damaged pages": func(b []byte) []byte {
			copy(b[4096:], randomBytes(len(b)-4096))
			return b
		},
		"truncated":    func(b []byte) []byte { return b[:4096] },
		"short header": func(b []byte) []byte { return b[:19] },
		"unknown format in the header": func(b []byte) []byte {
			b[47]++ // the lowest byte of the schema format number, 4 at most
			return b
		},
	}
	// SQLite would open the database with most of these, only to read it or as if it were right.
	for _, versions := range [][2]byte{{3, 2}, {3, 1}, {255, 2}, {0, 2}, {2, 3}, {2, 0}, {0, 0}} {
		damages[fmt.Sprintf("versions of the format %v", versions)] = func(b []byte) []byte {
			copy(b[18:], versions[:])
			return b
		}
	}
	for name, damage := range damages {
		damaged := damage(append([]byte(nil), good...))
		writeFile(t, path, damaged)
		s, err := open(t.Context(), dir, testMigrations(3))
		if !errors.Is(err, ErrCorrupt) || errors.Is(err, ErrKeyMismatch) {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil {
			closeTest(t, s)
		}
		if strings.HasPrefix(name, "versions") && string(readFile(t, path)) != string(damaged) {
			t.Errorf("%s: the database was changed", name)
		}
	}

	// The database was taken away and its log left behind: the log holds confirmed changes.
	writeFile(t, path, nil)
	writeFile(t, path+"-wal", randomBytes(100))
	if _, err := open(t.Context(), dir, testMigrations(3)); !errors.Is(err, ErrCorrupt) ||
		!strings.Contains(err.Error(), databaseFile+"-wal") {
		t.Errorf("log without database: %v", err)
	}
	if !exists(t, path+"-wal") {
		t.Error("the log was removed")
	}
}

func TestUpdateIsAllOrNothing(t *testing.T) {
	s := openTest(t, t.TempDir(), 2)
	before := queryInt(t, s, "SELECT count(*) FROM item")
	insert := func(tx *txn) error {
		_, err := tx.exec("INSERT INTO item (value) VALUES ('new')")
		return err
	}

	refused := errors.New("refused")
	err := s.update(t.Context(), func(tx *txn) error {
		if err := insert(tx); err != nil {
			return err
		}
		return refused
	})
	if !errors.Is(err, refused) {
		t.Errorf("error of the function: %v", err)
	}

	// A function that ignores the error of a statement does not get the rest committed.
	err = s.update(t.Context(), func(tx *txn) error {
		_ = insert(tx)
		_, first := tx.exec("INSERT INTO item (id, value) VALUES (1, 'taken')")
		if first == nil {
			t.Error("a repeated identifier was accepted")
		}
		if err := insert(tx); err == nil || err.Error() != first.Error() {
			t.Errorf("statement after an error: %v", err)
		}
		if _, err := tx.get("SELECT 1", nil, new(int)); err == nil {
			t.Error("query after an error ran")
		}
		return nil
	})
	if err == nil {
		t.Error("the transaction was committed after an error")
	}

	func() {
		defer func() { _ = recover() }()
		_ = s.update(t.Context(), func(tx *txn) error {
			_ = insert(tx)
			panic("in the function")
		})
	}()

	ctx, cancel := context.WithCancel(t.Context())
	err = s.update(ctx, func(tx *txn) error {
		defer cancel()
		return insert(tx)
	})
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrCommitUnknown) {
		t.Errorf("canceled before the commit: %v", err)
	}

	if got := queryInt(t, s, "SELECT count(*) FROM item"); got != before {
		t.Errorf("%d rows, want %d: a failed transaction left something", got, before)
	}
	mustExec(t, s, "INSERT INTO item (value) VALUES ('after')") // and the store still works
}

// Canceling undoes the transaction and says why, whenever it happens. The caller is never
// told that the result is unknown, and the store goes on.
func TestCanceledUpdate(t *testing.T) {
	s := openTest(t, t.TempDir(), 2)
	before := queryInt(t, s, "SELECT count(*) FROM item")
	insert := func(tx *txn) error {
		_, err := tx.exec("INSERT INTO item (value) VALUES ('canceled')")
		return err
	}
	const endless = "WITH RECURSIVE n(i) AS (SELECT test_cancel() UNION ALL SELECT i + 1 FROM n) "
	for name, fn := range map[string]func(context.CancelFunc, *txn) error{
		// Long enough for anything that watches the context to act before the commit.
		"after the statements": func(cancel context.CancelFunc, tx *txn) error {
			cancel()
			time.Sleep(20 * time.Millisecond)
			return nil
		},
		"before a statement": func(cancel context.CancelFunc, tx *txn) error {
			cancel()
			time.Sleep(20 * time.Millisecond)
			return insert(tx)
		},
		"during a write": func(cancel context.CancelFunc, tx *txn) error {
			cancelStatement = cancel
			_, err := tx.exec(endless + "INSERT INTO item (value) SELECT 'endless' FROM n")
			return err
		},
		"during a query": func(cancel context.CancelFunc, tx *txn) error {
			cancelStatement = cancel
			_, err := tx.get(endless+"SELECT count(*) FROM n", nil, new(int))
			return err
		},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		err := s.update(ctx, func(tx *txn) error {
			if err := insert(tx); err != nil {
				return err
			}
			return fn(cancel, tx)
		})
		cancel()
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrCommitUnknown) {
			t.Errorf("canceled %s: %v", name, err)
		}
		if err := s.WritesStopped(); err != nil {
			t.Errorf("canceled %s: %v", name, err)
		}
	}

	// Canceled while it waits for its turn to write.
	ctx, cancel := context.WithCancel(t.Context())
	err := s.update(t.Context(), func(*txn) error {
		result := make(chan error)
		go func() { result <- s.update(ctx, insert) }()
		cancel()
		return <-result
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("canceled while waiting: %v", err)
	}

	if got := queryInt(t, s, "SELECT count(*) FROM item"); got != before {
		t.Errorf("%d rows, want %d: a canceled transaction left something", got, before)
	}

	// Canceled once the commit has begun: too late, the changes are kept and nobody is told
	// otherwise.
	ctx, cancel = context.WithCancel(t.Context())
	err = transact(ctx, s.writer, s.WritesStopped, insert, func(tx *sql.Tx) error {
		cancel()
		time.Sleep(20 * time.Millisecond)
		return s.commit(tx)
	})
	if got := queryInt(t, s, "SELECT count(*) FROM item"); err != nil || got != before+1 {
		t.Errorf("canceled during the commit: %v; %d rows, want %d", err, got, before+1)
	}
	mustExec(t, s, "INSERT INTO item (value) VALUES ('after')")
}

// heldByOther gives the lock of the database to another connection, as another program would have it,
// until release is called.
func heldByOther(t *testing.T, s *Store) (release func()) {
	t.Helper()
	other, err := openPool(filepath.Join(s.dir.path, databaseFile), 1, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	tx, err := other.BeginTx(context.WithoutCancel(t.Context()), nil)
	if err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := errors.Join(tx.Rollback(), other.Close()); err != nil {
			t.Error(err)
		}
	}
}

// The wait for a lock that another program holds ends with the context, and says so.
func TestContextLimitsWaitForLock(t *testing.T) {
	s := openTest(t, t.TempDir(), 2)
	release := heldByOther(t, s)
	update := func(ctx context.Context) error {
		return s.update(ctx, func(*txn) error {
			t.Error("the function ran without the lock")
			return nil
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := update(ctx); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrIO) {
		t.Errorf("with a deadline: %v", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	time.AfterFunc(50*time.Millisecond, cancel)
	if err := update(ctx); !errors.Is(err, context.Canceled) || errors.Is(err, ErrIO) {
		t.Errorf("canceled: %v", err)
	}
	if err := s.WritesStopped(); err != nil {
		t.Error(err)
	}
	release()
	mustExec(t, s, "INSERT INTO item (value) VALUES ('after')")
}

// The lock to write is taken when the transaction begins. Taken later, after something was read,
// it could be refused at once, with no wait, because another program wrote meanwhile.
func TestUpdateLocksFirst(t *testing.T) {
	s := openTest(t, t.TempDir(), 2)
	other, err := sql.Open("sqlite", filepath.Join(s.dir.path, databaseFile)) // which does not wait
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	write := func() error {
		_, err := other.ExecContext(t.Context(), "INSERT INTO item (value) VALUES ('other')")
		return err
	}
	if err := s.update(t.Context(), func(*txn) error {
		if err := write(); primaryCode(err) != sqlite3.SQLITE_BUSY {
			t.Errorf("a write by another program during a transaction: %v", err)
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	if err := write(); err != nil {
		t.Errorf("after the transaction: %v", err)
	}
}

// Whenever the context ends, what update says is what happened: a transaction whose error is the
// one of the context left nothing, and one without error is there.
func TestCanceledAtAnyMoment(t *testing.T) {
	s := openTest(t, t.TempDir(), 2)
	const count = "SELECT count(*) FROM item"
	random := sequence{seed: newSeed(t)}
	rows, canceled := queryInt(t, s, count), 0
	whole := time.Millisecond // how long one takes
	for i := range 150 {
		ctx, cancel := context.WithCancel(t.Context())
		// In the commit, which takes almost all the time, and as often in what comes before it.
		limit := int(whole) >> random.below(12)
		start := time.Now()
		timer := time.AfterFunc(time.Duration(random.below(limit)), cancel)
		err := s.update(ctx, func(tx *txn) error {
			_, err := tx.exec("INSERT INTO item (value) VALUES ('x')")
			return err
		})
		timer.Stop()
		cancel()
		switch {
		case err == nil:
			rows++
			whole = min(max(time.Since(start), 10*time.Microsecond), time.Second)
		case errors.Is(err, context.Canceled) && !errors.Is(err, ErrCommitUnknown):
			canceled++
		default:
			t.Fatalf("round %d: %v", i, err)
		}
		if got := queryInt(t, s, count); got != rows {
			t.Fatalf("round %d: %d rows, want %d, after: %v", i, got, rows, err)
		}
	}
	t.Logf("%d canceled of 150", canceled)
}

// Writers take turns, and a reader sees one state from its first query to its last.
func TestConcurrentReadersAndWriters(t *testing.T) {
	s := openTest(t, t.TempDir(), 2)
	mustExec(t, s, "DELETE FROM item; INSERT INTO item VALUES (1, '0'), (2, '0')")
	const writers, each = 4, 25
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for range each {
				err := s.update(t.Context(), func(tx *txn) error {
					var n int
					if _, err := tx.get("SELECT CAST(value AS INTEGER) FROM item WHERE id = 1", nil, &n); err != nil {
						return err
					}
					for id := 1; id <= 2; id++ {
						if _, err := tx.exec("UPDATE item SET value = ? WHERE id = ?", fmt.Sprint(n+1), id); err != nil {
							return err
						}
					}
					return nil
				})
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	for range readers {
		wg.Go(func() {
			for range each {
				var a, b string
				err := s.view(t.Context(), func(tx *txn) error {
					if _, err := tx.get("SELECT value FROM item WHERE id = 1", nil, &a); err != nil {
						return err
					}
					_, err := tx.get("SELECT value FROM item WHERE id = 2", nil, &b)
					return err
				})
				if err != nil || a != b {
					t.Errorf("read %s and %s: %v", a, b, err)
				}
			}
		})
	}
	wg.Wait()
	if got := queryInt(t, s, "SELECT value FROM item WHERE id = 2"); got != writers*each {
		t.Errorf("%d updates kept, want %d", got, writers*each)
	}
	if err := s.view(t.Context(), func(tx *txn) error {
		_, err := tx.exec("DELETE FROM item")
		return err
	}); !errors.Is(err, ErrIO) {
		t.Errorf("write by a reader: %v", err)
	}
}

func TestCloseWaitsForOperations(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, 2)
	started, finish := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- s.update(context.Background(), func(tx *txn) error {
			close(started)
			<-finish
			_, err := tx.exec("INSERT INTO item (id, value) VALUES (5000, 'last')")
			return err
		})
	}()
	<-started
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("closed during a transaction: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	// New operations do not wait for the one in progress, which Close waits for.
	nothing := func(*txn) error { return nil }
	refused := make(chan error, 1)
	go func() {
		refused <- errors.Join(s.update(context.Background(), nothing), s.view(context.Background(), nothing))
	}()
	select {
	case err := <-refused:
		if want := ErrClosed.Error() + "\n" + ErrClosed.Error(); err == nil || err.Error() != want {
			t.Errorf("operations while it closes: %v", err)
		}
	case <-time.After(time.Minute):
		t.Error("operations wait while it closes")
	}
	again := make(chan error, 1)
	go func() { again <- s.Close() }()
	if _, err := Open(t.Context(), dir); !errors.Is(err, ErrInUse) {
		t.Errorf("the folder was released during a transaction: %v", err)
	}
	select {
	case err := <-again:
		t.Errorf("the second Close did not wait for the first: %v", err)
	default:
	}
	close(finish)
	if err := <-again; err != nil {
		t.Errorf("second Close: %v", err)
	}
	if err := <-result; err != nil {
		t.Errorf("transaction in progress: %v", err)
	}
	if err := <-closed; err != nil {
		t.Errorf("close: %v", err)
	}
	if err := s.update(t.Context(), nothing); !errors.Is(err, ErrClosed) {
		t.Errorf("update after close: %v", err)
	}
	if err := s.view(t.Context(), nothing); !errors.Is(err, ErrClosed) {
		t.Errorf("view after close: %v", err)
	}
	if got := queryInt(t, openTest(t, dir, 2), "SELECT count(*) FROM item WHERE id = 5000"); got != 1 {
		t.Error("the last transaction was lost")
	}
}
