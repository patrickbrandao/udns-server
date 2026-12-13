// Package store keeps everything that must survive a restart in one SQLite database, udns.db,
// in the data folder (specs/007). It is the only package that touches the database.
//
// The database is in write-ahead log mode with full synchronization: when a write returns
// without error, it is on disk. There is one writing connection, so writes happen one at a
// time, and a few reading ones, which never wait for the writer. One process at a time uses
// a data folder.
//
// The zones are also in memory, ready to answer queries from: see Store.Zones.
//
// Secrets are encrypted with a key derived from the master key, which is in a file of its
// own, master.key, next to the database.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	databaseFile = "udns.db"

	// readers is the number of reading connections. Each one may keep 2 MiB of pages in
	// memory; DNS answers never use them (specs/001, RF-03).
	readers = 4
)

// ServerID is the identity of a server: 64 bits drawn on its first start, never zero.
type ServerID uint64

// String returns the identity as 16 hexadecimal digits.
func (id ServerID) String() string { return fmt.Sprintf("%016x", uint64(id)) }

// Store is the open database of a server. Its methods may be called concurrently.
type Store struct {
	dir      *folder // holds the data folder for this process
	id       ServerID
	keys     *keyring
	warnings []string

	// What tests replace: the clock, and the rules of acceptRRset, to be of another version.
	now    func() time.Time
	accept func(Key, RawRRset) (dns.RRset, error)

	writer *sql.DB // one connection
	reader *sql.DB

	// copies has the zones in memory. Only who holds the writing connection changes it.
	copies atomic.Pointer[zoneCopies]

	subscriptionsMu sync.Mutex
	subscriptions   map[*Subscription]struct{}

	// stopped holds the error of every write since a commit had an unknown result.
	stopped atomic.Pointer[error]

	// Close sets closed, which refuses new operations, and then waits for the ones in progress.
	mu         sync.Mutex // of closed, and held to add to operations
	closed     bool
	operations sync.WaitGroup
	closing    sync.Once
}

// Open opens the database in the folder dir, creating what does not exist yet: the folder,
// the master key, the database and the identity of the server. It brings the schema to the
// version of this program, after copying the database, and reads the zones into memory. The
// caller must call Close.
//
// The error wraps one of the errors of this package when the cause has one.
func Open(ctx context.Context, dir string) (*Store, error) {
	migrations, err := loadMigrations(migrationFiles)
	if err != nil {
		return nil, err
	}
	s, err := open(ctx, dir, migrations)
	if err != nil {
		return nil, err
	}
	if err := s.loadZones(ctx); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("data folder %s: read the zones: %w", s.dir.path, err)
	}
	return s, nil
}

func open(ctx context.Context, path string, migrations []migration) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("data folder: %w", err)
	}
	s := &Store{now: time.Now, accept: acceptRRset, subscriptions: map[*Subscription]struct{}{}}
	if s.dir, err = openFolder(path); err == nil {
		if err = s.start(ctx, migrations); err != nil {
			_ = s.release()
		}
	}
	if err != nil {
		return nil, fmt.Errorf("data folder %s: %w", path, err)
	}
	return s, nil
}

func (s *Store) start(ctx context.Context, migrations []migration) error {
	if err := s.prepareFiles(); err != nil {
		return err
	}
	path := filepath.Join(s.dir.path, databaseFile)
	var err error
	if s.writer, err = openPool(path, 1, true); err != nil {
		return err
	}

	// Everything that may refuse the database comes before the first change to it.
	version, err := schemaVersion(ctx, s.writer, len(migrations))
	if err != nil {
		return fmt.Errorf("%s: %w", databaseFile, err)
	}
	initialized := false
	if version > 0 {
		if initialized, err = s.loadServer(ctx); err != nil {
			return err
		}
	}
	if !initialized {
		if err := s.obtainKey(version); err != nil {
			return err
		}
	}

	if err := s.useWAL(ctx); err != nil {
		return err
	}
	if err := s.migrate(ctx, version, migrations); err != nil {
		return err
	}
	if !initialized {
		if err := s.createServer(ctx); err != nil {
			return err
		}
	}
	s.reader, err = openPool(path, readers, false)
	return err
}

// leftoverName matches the files that only an interrupted start leaves behind: a key or a
// copy of the database still being written, and what SQLite may keep next to the copy.
var leftoverName = regexp.MustCompile(`^(` + regexp.QuoteMeta(masterKeyFile) + `|` + regexp.QuoteMeta(databaseFile) +
	`\.schema-[0-9]+)` + regexp.QuoteMeta(tmpSuffix) + `(-journal|-wal|-shm)?$`)

// prepareFiles removes what an interrupted start left half written and makes sure that the
// database exists, is a regular file and is closed to other users. SQLite gives the files it
// creates next to the database the mode of the database.
//
// No connection to the database may exist yet, as checkHeader opens the file: on POSIX systems,
// closing any descriptor of a file drops the locks that SQLite holds on it in this process. The
// lock of the folder sees to it that no other Store of this process has one either.
func (s *Store) prepareFiles() error {
	entries, err := s.dir.list()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if leftoverName.MatchString(entry.Name()) {
			if err := s.dir.remove(entry.Name()); err != nil {
				return err
			}
		}
		if copyName.MatchString(entry.Name()) {
			s.restrictCopy(entry)
		}
	}

	const wal, shm = databaseFile + "-wal", databaseFile + "-shm"
	sizes := map[string]int64{databaseFile: -1}
	for _, name := range []string{databaseFile, wal, shm} {
		info, err := s.dir.root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fileError("examine a file", err)
		}
		// The lock is on this folder: a link would lead to a database that it does not protect.
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ErrIO, name)
		}
		sizes[name] = info.Size()
		opened, err := s.dir.restrict(name, info)
		if err != nil {
			return err
		}
		if opened {
			s.warnOpened(name)
		}
	}
	if sizes[databaseFile] <= 0 && sizes[wal] > 0 {
		return fmt.Errorf("%w: %s is missing or empty, but %s, with its last changes, is there; "+
			"put the database back, or move %[3]s away to start without data", ErrCorrupt, databaseFile, wal)
	}
	if sizes[databaseFile] >= 0 {
		return s.dir.checkHeader()
	}
	if err := s.dir.create(databaseFile, nil); err != nil {
		return err
	}
	return s.dir.sync()
}

// restrictCopy closes to other users a copy made before a migration, which holds as much as
// the database. The server does not need the copy: what fails here does not stop it.
func (s *Store) restrictCopy(entry fs.DirEntry) {
	info, err := entry.Info()
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	switch opened, err := s.dir.restrict(entry.Name(), info); {
	case err != nil:
		s.warn("%s can be read by other users, and its mode was not changed: %v", entry.Name(), err)
	case opened:
		s.warnOpened(entry.Name())
	}
}

func (s *Store) warnOpened(name string) {
	s.warn("%s could be read by other users; its mode is now 0600", name)
}

// loadServer reads the identity of the server and checks the master key against the
// database. It returns false if the first start stopped before writing them.
func (s *Store) loadServer(ctx context.Context) (bool, error) {
	var identity, check []byte
	var found bool
	err := view(ctx, s.writer, func(t *txn) (err error) {
		found, err = t.get("SELECT identity, key_check FROM server", nil, &identity, &check)
		return err
	})
	if err != nil || !found {
		return false, err
	}

	master, opened, err := s.dir.readMasterKey()
	if errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("%w: %s has data and %s is not there; restore the key file that goes with this "+
			"database. No data was changed", ErrKeyMissing, databaseFile, masterKeyFile)
	}
	if err != nil {
		return false, err
	}
	if err := s.useKey(master, opened); err != nil {
		return false, err
	}
	switch err := s.keys.verify(check); {
	case errors.Is(err, ErrKeyMismatch):
		return false, fmt.Errorf("%w: %s belongs to another database; restore the key file that goes with %s. "+
			"The database is not damaged, and no data was changed", err, masterKeyFile, databaseFile)
	case err != nil:
		return false, err
	}
	if len(identity) != 8 {
		return false, fmt.Errorf("%w: the identity of the server has %d bytes", ErrCorrupt, len(identity))
	}
	s.id = ServerID(binary.BigEndian.Uint64(identity))
	return true, nil
}

// obtainKey reads the master key of a server without data, or creates it. version is the one
// of the schema of the database, 0 if it is empty.
func (s *Store) obtainKey(version int) error {
	master, opened, err := s.dir.readMasterKey()
	found := err == nil
	if errors.Is(err, fs.ErrNotExist) {
		master, err = s.dir.createMasterKey()
	}
	if err != nil {
		return err
	}
	if found && version == 0 {
		// A first start that was interrupted leaves this too, so it is not refused.
		s.warn("%s was already there and %s was missing or empty: the server starts without data. "+
			"If it had data, stop it and restore the database", masterKeyFile, databaseFile)
	}
	return s.useKey(master, opened)
}

func (s *Store) useKey(master []byte, opened bool) (err error) {
	if opened {
		s.warn("%s could be read by other users; its mode is now 0600. If someone may have read it, "+
			"replace the secrets of this server", masterKeyFile)
	}
	s.keys, err = newKeyring(master)
	return err
}

// createServer draws the identity of a new server and ties the database to the master key.
func (s *Store) createServer(ctx context.Context) error {
	identity := make([]byte, 8)
	for s.id == 0 {
		_, _ = rand.Read(identity) // never fails: the program ends if the system has no random source
		s.id = ServerID(binary.BigEndian.Uint64(identity))
	}
	return s.write(ctx, func(t *txn) error {
		_, err := t.exec("INSERT INTO server (one, identity, key_check) VALUES (1, ?, ?)", identity, s.keys.check[:])
		return err
	})
}

// useWAL puts the database in write-ahead log mode, where readers and the writer do not wait
// for each other. The mode is recorded in the file, except in a copy made by migrate.
func (s *Store) useWAL(ctx context.Context) error {
	var mode string
	if err := s.writer.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&mode); err != nil {
		return dbError("set the write-ahead log", err)
	}
	if mode != "wal" {
		return fmt.Errorf("%w: the file system of the data folder does not support the write-ahead log of SQLite "+
			"(journal mode %q); use a local file system", ErrIO, mode)
	}
	return nil
}

func (s *Store) warn(format string, args ...any) {
	s.warnings = append(s.warnings, fmt.Sprintf(format, args...))
}

// Warnings returns what Open found and the operator should know, for the service log.
func (s *Store) Warnings() []string { return append([]string(nil), s.warnings...) }

// ServerID returns the identity of this server.
func (s *Store) ServerID() ServerID { return s.id }

// operation lets an operation run until done is called, unless the store was closed.
func (s *Store) operation() (done func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	s.operations.Add(1)
	return s.operations.Done, nil
}

// view runs fn in a transaction that reads a single state of the database, at the same time
// as other readers and the writer. fn must not call the store.
func (s *Store) view(ctx context.Context, fn func(*txn) error) error {
	done, err := s.operation()
	if err != nil {
		return err
	}
	defer done()
	return view(ctx, s.reader, fn)
}

// update runs fn in the only writing transaction and commits it. See write for what an error
// means. fn must not call the store.
func (s *Store) update(ctx context.Context, fn func(*txn) error) error {
	done, err := s.operation()
	if err != nil {
		return err
	}
	defer done()
	return s.write(ctx, fn)
}

// WritesStopped returns nil while the store accepts writes. After a commit of unknown result
// (ErrCommitUnknown), it returns the error that every write gets, which wraps ErrWritesStopped
// and says the cause. It never goes back to nil: the server must restart.
func (s *Store) WritesStopped() error {
	if err := s.stopped.Load(); err != nil {
		return *err
	}
	return nil
}

// Close waits for the operations in progress, closes the database and releases the data
// folder. From the moment it is called, new operations fail with ErrClosed, without waiting.
// Closing again only waits for the first call to end.
func (s *Store) Close() (err error) {
	s.closing.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.operations.Wait()
		err = s.release()
	})
	return err
}

// release closes what is open, the data folder last. Closing the last connection moves the
// write-ahead log into the database file.
func (s *Store) release() error {
	var errs []error
	for _, db := range []*sql.DB{s.reader, s.writer} {
		if db != nil {
			errs = append(errs, dbError("close the database", db.Close()))
		}
	}
	return errors.Join(append(errs, s.dir.close())...)
}
