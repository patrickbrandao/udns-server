package store

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// replaceLog makes the only open descriptor of the write-ahead log, the one of the writing
// connection, lead to a device, and returns the function that undoes it. SQLite does not
// notice: the errors that it gets are real ones of the system. The readers, which open the log
// later, get the file.
func replaceLog(t *testing.T, dir, device string) (undo func()) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	const open = "/proc/self/fd"
	entries, err := os.ReadDir(open)
	if err != nil {
		t.Fatal(err)
	}
	var found []int
	for _, e := range entries {
		// One of them was the descriptor of the list itself, and is closed now.
		target, err := os.Readlink(filepath.Join(open, e.Name()))
		if err == nil && target == filepath.Join(dir, databaseFile+"-wal") {
			fd, err := strconv.Atoi(e.Name())
			if err != nil {
				t.Fatal(err)
			}
			found = append(found, fd)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d open descriptors of the log, want the one of the writer", len(found))
	}
	saved, err := syscall.Dup(found[0])
	if err != nil {
		t.Fatal(err)
	}
	replace := func(from int) {
		if err := syscall.Dup3(from, found[0], syscall.O_CLOEXEC); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Close(from); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := syscall.Open(device, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	replace(fd)
	return func() { replace(saved) }
}

func insertMany(tx *txn) error {
	_, err := tx.exec("INSERT INTO item (id, value) SELECT id + 10000, value FROM item WHERE id <= 2000")
	return err
}

// Criterion of task 081: the sync of a commit fails, so nobody knows whether the transaction
// is on disk. /dev/null takes the writes and refuses the sync.
func TestCommitSyncFails(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, 2)
	mustExec(t, s, "INSERT INTO item (id, value) VALUES (5000, 'confirmed')")
	const confirmed = "SELECT count(*) FROM item WHERE id = 5000"
	const unknown = "SELECT count(*) FROM item WHERE id > 10000"

	undo := replaceLog(t, dir, "/dev/null")
	err := s.update(t.Context(), insertMany)
	undo()
	if !errors.Is(err, ErrCommitUnknown) || !errors.Is(err, ErrIO) || errors.Is(err, ErrWritesStopped) {
		t.Fatalf("commit whose sync failed: %v", err)
	}
	// The disk is well again, but the writes stay stopped.
	if err := checkStopped(t.Context(), s); err != nil {
		t.Error(err)
	}
	if a, b := queryInt(t, s, confirmed), queryInt(t, s, unknown); a != 1 || b != 0 {
		t.Errorf("reading after the failure: %d confirmed, %d of the failed transaction", a, b)
	}

	crashed := copyFiles(t, dir)
	closeTest(t, s)
	for how, dir := range map[string]string{"closed": dir, "crashed": crashed} {
		s := openTest(t, dir, 2)
		if a, b := queryInt(t, s, confirmed), queryInt(t, s, unknown); a != 1 || (b != 0 && b != 2000) {
			t.Errorf("%s and opened again: %d confirmed, %d of the failed transaction", how, a, b)
		}
		if s.WritesStopped() != nil {
			t.Errorf("%s and opened again: %v", how, s.WritesStopped())
		}
		mustExec(t, s, "DELETE FROM item WHERE id = 5000")
	}
}

// A disk that is full at the commit has a known result: nothing was written.
func TestCommitDiskFull(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, 2)
	// Nothing in the log: when SQLite undoes the transaction, it reads pages again, and the
	// device would answer with zeros.
	if _, err := s.writer.ExecContext(t.Context(), "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	undo := replaceLog(t, dir, "/dev/full")
	err := s.update(t.Context(), insertMany)
	undo()
	if !errors.Is(err, ErrFull) || errors.Is(err, ErrCommitUnknown) || s.WritesStopped() != nil {
		t.Fatalf("commit on a full disk: %v; state: %v", err, s.WritesStopped())
	}
	const rows = "SELECT count(*) FROM item WHERE id > 10000"
	if got := queryInt(t, openTest(t, copyFiles(t, dir), 2), rows); got != 0 {
		t.Errorf("%d rows after a crash", got)
	}
	if err := s.update(t.Context(), insertMany); err != nil {
		t.Errorf("after there is space again: %v", err)
	}
	if got := queryInt(t, s, rows); got != 2000 {
		t.Errorf("%d rows, want 2000", got)
	}
}

// A sync of the store itself that fails is not taken for done. A pipe has no disk to sync to.
func TestFileSyncFails(t *testing.T) {
	d, err := openFolder(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.close() }()
	path := filepath.Join(d.path, "pipe")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	writer, err := os.OpenFile(path, os.O_RDWR, 0) // without it, opening to read would wait
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	if err := d.syncFile("pipe"); !errors.Is(err, ErrIO) || !errors.Is(err, syscall.EINVAL) {
		t.Errorf("sync of a pipe: %v", err)
	}
}
