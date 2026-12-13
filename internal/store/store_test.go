package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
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
	for _, name := range []string{databaseFile, masterKeyFile} {
		if err := os.Chmod(filepath.Join(dir, name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := openTest(t, dir, 1)
	if got := strings.Join(s.Warnings(), "\n"); len(s.Warnings()) != 2 ||
		!strings.Contains(got, databaseFile) || !strings.Contains(got, masterKeyFile) {
		t.Errorf("warnings: %q", got)
	}
	for _, name := range []string{databaseFile, masterKeyFile} {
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
		"truncated": func(b []byte) []byte { return b[:4096] },
	}
	for name, damage := range damages {
		writeFile(t, path, damage(append([]byte(nil), good...)))
		_, err := open(t.Context(), dir, testMigrations(3))
		if !errors.Is(err, ErrCorrupt) || errors.Is(err, ErrKeyMismatch) {
			t.Errorf("%s: %v", name, err)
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
	if !errors.Is(err, context.Canceled) {
		t.Errorf("canceled before the commit: %v", err)
	}

	if got := queryInt(t, s, "SELECT count(*) FROM item"); got != before {
		t.Errorf("%d rows, want %d: a failed transaction left something", got, before)
	}
	mustExec(t, s, "INSERT INTO item (value) VALUES ('after')") // and the store still works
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
	if _, err := Open(t.Context(), dir); !errors.Is(err, ErrInUse) {
		t.Errorf("the folder was released during a transaction: %v", err)
	}
	close(finish)
	if err := <-result; err != nil {
		t.Errorf("transaction in progress: %v", err)
	}
	if err := <-closed; err != nil {
		t.Errorf("close: %v", err)
	}
	nothing := func(*txn) error { return nil }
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
