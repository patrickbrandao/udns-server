package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// fillLog makes the only open descriptor of the write-ahead log, the one of the writing connection,
// lead to a disk that is always full, and returns the function that undoes it. SQLite does not
// notice: the errors that it gets are real ones of the system. The readers, which open the log
// later, get the file.
func fillLog(t *testing.T, dir string) (undo func()) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	const open, full = "/proc/self/fd", "/dev/full"
	log := filepath.Join(dir, databaseFile+"-wal")
	entries, err := os.ReadDir(open)
	if err != nil {
		t.Fatal(err)
	}
	var found []int
	for _, e := range entries {
		// One of them was the descriptor of the list itself, and is closed now.
		target, err := os.Readlink(filepath.Join(open, e.Name()))
		if err == nil && target == log {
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
	// replace makes the descriptor, which still leads to target, lead to where from does. Another
	// one closed and opened meanwhile with the same number would be a file of something else.
	replace := func(from int, target string) {
		if now, err := os.Readlink(filepath.Join(open, strconv.Itoa(found[0]))); err != nil || now != target {
			t.Fatalf("the descriptor of the log leads to %s, want %s: %v", now, target, err)
		}
		if err := syscall.Dup3(from, found[0], syscall.O_CLOEXEC); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Close(from); err != nil {
			t.Fatal(err)
		}
	}
	device, err := syscall.Open(full, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := syscall.Dup(found[0])
	if err != nil {
		t.Fatal(err)
	}
	replace(device, log)
	return func() { replace(saved, full) }
}

// withoutSync runs f in a thread where the system refuses every fsync, with an input/output error,
// and does all the rest: what f writes is in the files.
func withoutSync(t *testing.T, f func()) {
	t.Helper()
	refusing(t, syscall.EIO, []uint32{syscall.SYS_FSYNC, syscall.SYS_FDATASYNC}, f)
}

// refusing runs f in a thread where the system answers some calls only with an error.
func refusing(t *testing.T, refusal syscall.Errno, calls []uint32, f func()) {
	t.Helper()
	// From linux/prctl.h, linux/seccomp.h and linux/filter.h.
	const (
		setNoNewPrivs, setSeccomp, modeFilter = 38, 22, 2
		load, jumpIfEqual, answer             = 0x20, 0x15, 0x06
		refuse, allow                         = 0x00050000, 0x7fff0000
	)
	filter := []syscall.SockFilter{{Code: load, K: 0}} // the number of the system call
	for _, call := range calls {
		filter = append(filter, syscall.SockFilter{Code: jumpIfEqual, K: call, Jf: 1},
			syscall.SockFilter{Code: answer, K: refuse | uint32(refusal)}) //nolint:gosec // G115: the number of an error
	}
	filter = append(filter, syscall.SockFilter{Code: answer, K: allow})
	program := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} //nolint:gosec // G115: a few
	failed := make(chan error)
	go func() {
		defer close(failed)
		// Never unlocked, so the thread ends with this function, and the filter with it.
		runtime.LockOSThread()
		_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, setNoNewPrivs, 1, 0, 0, 0, 0)
		if errno == 0 {
			_, _, errno = syscall.RawSyscall(syscall.SYS_PRCTL, setSeccomp, modeFilter,
				uintptr(unsafe.Pointer(&program))) //nolint:gosec // G103: the system call takes the address of the program
		}
		if errno != 0 {
			failed <- errno
			return
		}
		f()
	}()
	if err := <-failed; err != nil {
		t.Fatalf("the system does not accept a filter of system calls: %v", err)
	}
}

func insertMany(tx *txn) error {
	_, err := tx.exec("INSERT INTO item (id, value) SELECT id + 10000, value FROM item WHERE id <= 2000")
	return err
}

// The sync of a commit fails, so nobody knows whether the transaction is on disk. Here it is, whole,
// in the log: a crash brings it back, and a clean close, which follows what SQLite has in memory,
// throws it away.
func TestCommitSyncFails(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, 2)
	mustExec(t, s, "INSERT INTO item (id, value) VALUES (5000, 'confirmed')")
	const confirmed = "SELECT count(*) FROM item WHERE id = 5000"
	const unknown = "SELECT count(*) FROM item WHERE id > 10000"

	var err error
	withoutSync(t, func() { err = s.update(t.Context(), insertMany) })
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
	for how, test := range map[string]struct {
		dir  string
		want int
	}{"closed": {dir, 0}, "crashed": {crashed, 2000}} {
		s := openTest(t, test.dir, 2)
		if a, b := queryInt(t, s, confirmed), queryInt(t, s, unknown); a != 1 || b != test.want {
			t.Errorf("%s and opened again: %d confirmed, %d of the failed transaction, want %d", how, a, b, test.want)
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
	undo := fillLog(t, dir)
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

// A crash left the log and not its index, which SQLite makes again when it opens the database. It does
// not say that it could not for lack of space: the store does, and only then.
func TestOpenOnFullDisk(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, 2)
	mustExec(t, s, "INSERT INTO item (id, value) VALUES (5000, 'last')")
	crashed := copyFiles(t, dir, shmFile)
	before := folderText(t, crashed)
	// How Go and SQLite write in files.
	writes := []uint32{syscall.SYS_WRITE, syscall.SYS_PWRITE64}
	try := func(refusal syscall.Errno, calls []uint32) (err error) {
		refusing(t, refusal, calls, func() {
			var opened *Store
			if opened, err = open(t.Context(), crashed, testMigrations(2)); err == nil {
				_ = opened.Close()
			}
		})
		if got := folderText(t, crashed); got != before {
			t.Errorf("%v: the folder changed:\n%s\nwas\n%s", refusal, got, before)
		}
		return err
	}
	if err := try(syscall.ENOSPC, writes); !errors.Is(err, ErrFull) || !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("full disk: %v", err)
	}
	if err := try(syscall.EIO, writes); !errors.Is(err, ErrIO) || errors.Is(err, ErrFull) || !errors.Is(err, syscall.EIO) {
		t.Errorf("disk that fails: %v", err)
	}
	// When the write of the store goes in, only what SQLite says is known.
	if err := try(syscall.ENOSPC, writes[1:]); !errors.Is(err, ErrIO) || errors.Is(err, ErrFull) || strings.Contains(err.Error(), probeFile) {
		t.Errorf("a disk that is no longer full: %v", err)
	}
	if got := queryInt(t, openTest(t, crashed, 2), "SELECT count(*) FROM item WHERE id = 5000"); got != 1 {
		t.Errorf("after there is space again: %d rows", got)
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
