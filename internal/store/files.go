package store

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"

	sqlite3 "modernc.org/sqlite/lib"
)

const (
	// fileMode is the mode of every file of the store: the key, the secrets, the password
	// hashes and the personal data are for the service user only (specs/003).
	fileMode = 0o600
	// othersMode has the permissions of everyone else.
	othersMode = 0o077
	// dirMode is the mode of the data folder, when the store has to create it.
	dirMode = 0o750
)

// folder is the data folder. Every file of the store is named inside it, and a symbolic link
// that leads out of it is never followed.
type folder struct {
	path string // absolute
	root *os.Root
	lock *os.File
}

// openFolder opens the data folder, creating it if needed, and takes it for this process,
// until close.
//
// The lock is a flock on the folder itself. The kernel drops it when the process ends, also
// by SIGKILL, so nothing stays behind that a person or the next process has to clean, and no
// lock file can be deleted under a running server. It belongs to the folder, not to its
// path: it holds between containers that mount the same volume, and through symbolic links.
func openFolder(path string) (*folder, error) {
	if err := os.MkdirAll(path, dirMode); err != nil {
		return nil, fileError("create the folder", err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fileError("open the folder", err)
	}
	d := &folder{path: path, root: root}
	if d.lock, err = root.Open("."); err != nil {
		_ = d.close()
		return nil, fileError("open the folder", err)
	}
	if err := flock(d.lock); err != nil {
		_ = d.close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrInUse
		}
		return nil, fileError("lock the folder, which must be on a local file system that supports locks", err)
	}
	return d, nil
}

func flock(f *os.File) error {
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var lockErr error
	err = raw.Control(func(fd uintptr) {
		for {
			lockErr = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB)
			if !errors.Is(lockErr, syscall.EINTR) {
				return
			}
		}
	})
	return errors.Join(err, lockErr)
}

// close releases the folder.
func (d *folder) close() error {
	err := d.root.Close()
	if d.lock != nil {
		err = errors.Join(err, d.lock.Close())
	}
	return fileError("release the folder", err)
}

// sync makes the creation, renaming and removal of files durable.
func (d *folder) sync() error { return d.syncFile(".") }

// syncFile makes the content of a file durable.
func (d *folder) syncFile(name string) error {
	f, err := d.root.Open(name)
	if err != nil {
		return fileError("sync", err)
	}
	defer func() { _ = f.Close() }()
	return fileError("sync", f.Sync())
}

// create creates a file, which must not exist, with the content, and syncs it. When it fails, it removes
// what it made, and only that.
func (d *folder) create(name string, content []byte) error {
	f, err := d.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return fileError("create a file", err)
	}
	_, err = f.Write(content)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		_ = d.root.Remove(name)
	}
	return fileError("create a file", err)
}

// replace gives a finished file its final name, durably.
func (d *folder) replace(tmp, name string) error {
	if err := d.root.Rename(tmp, name); err != nil {
		return fileError("rename a file", err)
	}
	return d.sync()
}

const (
	sqliteMagic = "SQLite format 3\x00" // begins every SQLite database

	// headerSize is how much checkHeader needs of the beginning of the database.
	headerSize = len(sqliteMagic) + 4
)

// readHeader reads the beginning of the database, or nothing if it is shorter than that.
func (d *folder) readHeader() ([]byte, error) {
	f, err := d.root.Open(databaseFile)
	if err != nil {
		return nil, fileError("open the database", err)
	}
	defer func() { _ = f.Close() }()
	header := make([]byte, headerSize)
	switch _, err := io.ReadFull(f, header); {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return nil, nil
	case err != nil:
		return nil, fileError("read the header of the database", err)
	}
	return header, nil
}

// checkHeader refuses a database whose format has a version that SQLite does not have, as after a
// byte changed on the disk. SQLite itself opens it only for reading, says nothing, and fails at the
// first write. Anything else that is wrong is for SQLite to find, also a file without a header: it
// is empty before the first write, and a power failure during that one may leave part of a page.
func checkHeader(header []byte) error {
	if len(header) < headerSize || string(header[:len(sqliteMagic)]) != sqliteMagic {
		return nil
	}
	// SQLite has the versions 1, without the write-ahead log, and 2, with it.
	if write, read := header[18], header[19]; write < 1 || write > 2 || read < 1 || read > 2 {
		return fmt.Errorf("%w: the header of %s has an unknown version of the file format (%d to write, %d to read). "+
			"No data was changed", ErrCorrupt, databaseFile, write, read)
	}
	return nil
}

// remove removes a file.
func (d *folder) remove(name string) error { return fileError("remove a file", d.root.Remove(name)) }

// list returns what is in the folder.
func (d *folder) list() ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(d.root.FS(), ".")
	return entries, fileError("list the folder", err)
}

// checkWritable refuses a file of the database that this process cannot write. SQLite would open it
// only to read, say nothing, and fail at the first change. It leaves out a file that restrict will
// give the mode fileMode, or refuse. Like readHeader, it opens the file: see prepareFiles.
func (d *folder) checkWritable(name string, info fs.FileInfo) error {
	if info.Mode().Perm()&othersMode != 0 {
		return nil
	}
	f, err := d.root.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("%w; the user of the service must be able to write %s. No data was changed",
			fileError("open a file to write", err), name)
	}
	return fileError("close a file", f.Close())
}

// probeFile is the file that explain writes. Its name ends in tmpSuffix.
const probeFile = databaseFile + ".probe"

// explain adds to an error that SQLite gave for a file, when the store could not open, the one that the
// system gives to who writes in the folder now. The text of SQLite has only a number, also when the
// disk is full: it is so when there is no room for the index of the write-ahead log, its first write.
func (d *folder) explain(err error) error {
	if primaryCode(err) == sqlite3.SQLITE_OK || !errors.Is(err, ErrIO) {
		return err
	}
	const name, size = probeFile + tmpSuffix, 32 << 10 // the size of that index
	switch cause := d.create(name, make([]byte, size)); {
	case cause == nil:
		_ = d.root.Remove(name)
		return err // the cause is another one
	case errors.Is(cause, fs.ErrExist):
		return err // the file is of someone else, and says nothing of the cause
	default:
		return fmt.Errorf("a test write in the data folder failed too: %w; the first error was: %w", cause, err)
	}
}

// restrict gives a file of the store the mode fileMode if the group or the other users have
// any access to it, and returns whether they had.
func (d *folder) restrict(name string, info fs.FileInfo) (bool, error) {
	if info.Mode().Perm()&othersMode == 0 {
		return false, nil
	}
	if err := d.root.Chmod(name, fileMode); err != nil {
		return false, fileError("close a file to other users", err)
	}
	return true, nil
}
