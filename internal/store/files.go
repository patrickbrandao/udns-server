package store

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

const (
	// fileMode is the mode of every file of the store: the key, the secrets, the password
	// hashes and the personal data are for the service user only (specs/003).
	fileMode = 0o600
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

// create creates a file, which must not exist, with the content, and syncs it.
func (d *folder) create(name string, content []byte) error {
	f, err := d.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return fileError("create a file", err)
	}
	_, err = f.Write(content)
	if err == nil {
		err = f.Sync()
	}
	return fileError("create a file", errors.Join(err, f.Close()))
}

// replace gives a finished file its final name, durably.
func (d *folder) replace(tmp, name string) error {
	if err := d.root.Rename(tmp, name); err != nil {
		return fileError("rename a file", err)
	}
	return d.sync()
}

// remove removes a file.
func (d *folder) remove(name string) error { return fileError("remove a file", d.root.Remove(name)) }

// list returns what is in the folder.
func (d *folder) list() ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(d.root.FS(), ".")
	return entries, fileError("list the folder", err)
}

// restrict takes from the group and from the other users the access to a file of the store.
// It returns whether there was something to take.
func (d *folder) restrict(name string, info fs.FileInfo) (bool, error) {
	if info.Mode().Perm()&0o077 == 0 {
		return false, nil
	}
	if err := d.root.Chmod(name, info.Mode().Perm()&0o700); err != nil {
		return false, fileError("close a file to other users", err)
	}
	return true, nil
}
