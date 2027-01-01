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
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	databaseFile = "udns.db"
	walFile      = databaseFile + "-wal" // the names are of SQLite
	shmFile      = databaseFile + "-shm"

	// readers is the number of reading connections. Each one may keep 2 MiB of pages in
	// memory; DNS answers never use them (specs/001, RF-03).
	readers = 4

	// GroupIDSize is the byte length of the group identity (specs/008).
	GroupIDSize = 16
)

// ServerID is the identity of a server: 64 bits drawn on its first start, never zero.
type ServerID uint64

// String returns the identity as 16 hexadecimal digits.
func (id ServerID) String() string { return fmt.Sprintf("%016x", uint64(id)) }

// ParseServerID reads what ServerID.String writes.
func ParseServerID(s string) (ServerID, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 8 {
		return 0, errors.New("a server identity has 16 hexadecimal digits")
	}
	return ServerID(binary.BigEndian.Uint64(b)), nil
}

// Store is the open database of a server. Its methods may be called concurrently.
type Store struct {
	dir      *folder // holds the data folder for this process
	id       ServerID
	keyMu    sync.RWMutex // protects keys (lock order: s.writer / s.reader -> s.turns -> s.keyMu)
	keys     *keyring
	warnings []string

	// What tests replace: the clock, the monotonic clock, the rules of acceptRRset, to be of another version, and the
	// limits maxReserve, signLimit, snapshotBudget and snapshot RAM bounds.
	now                     func() time.Time
	running                 func() time.Duration
	accept                  func(Key, RawRRset) (dns.RRset, error)
	replaceMasterKey        func(tmp, dst string) error
	maxReserve              int
	signLimit               time.Duration
	snapshotBudget          int
	maxSnapshotOwnerBytes   int64
	maxSnapshotTrackEntries int

	syncStateMu     sync.RWMutex
	groupID         []byte
	firstCopyDone   atomic.Bool
	hasRRsetMeta    bool
	hasRecordGroups bool

	ttl *ttlTracker

	writer *sql.DB // one connection
	reader *sql.DB

	// turns has room for as many transactions as may be at work at the same time: see inTurn.
	turns chan struct{}

	// copies has the zones in memory. Only who holds the writing connection changes it.
	copies atomic.Pointer[zoneCopies]
	// defaultCertSummaries caches only the two scalar UI flags (DNS01Enabled, Status) for
	// live zones that have a default certificate (id == DefaultZoneCertID). It lives outside
	// zoneCopies so the DNS hot path stays untouched and stays nil (0 bytes) when unused.
	// Only who holds the writing connection changes it.
	defaultCertSummaries atomic.Pointer[map[string]DefaultZoneCertSummary]
	signer               Signer // may be nil; only who holds the writing connection uses it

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
	if err := s.loadSyncState(ctx); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("data folder %s: read the sync state: %w", s.dir.path, err)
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
	begin := time.Now()
	s := &Store{now: time.Now, running: func() time.Duration { return time.Since(begin) }, ttl: newTTLTracker(),
		accept: acceptRRset, maxReserve: maxReserve, signLimit: signLimit, snapshotBudget: snapshotChunkBudget,
		subscriptions: map[*Subscription]struct{}{},
		turns:         make(chan struct{}, max(1, runtime.GOMAXPROCS(0)-2))}
	if s.dir, err = openFolder(path); err == nil {
		if err = s.start(ctx, migrations); err != nil {
			err = s.dir.explain(err)
			_ = s.release()
		}
	}
	if err != nil {
		return nil, fmt.Errorf("data folder %s: %w", path, err)
	}
	return s, nil
}

func (s *Store) start(ctx context.Context, migrations []migration) error {
	files, err := s.prepareFiles()
	if err != nil {
		return err
	}
	// Everything that may refuse the database comes before the first change to it.
	path := filepath.Join(s.dir.path, databaseFile)
	var version int
	var initialized bool
	if files[walFile] > 0 {
		if version, initialized, err = s.inspectLogged(ctx, path, files, len(migrations)); err != nil {
			return err
		}
	}
	if s.writer, err = openPool(path, 1, true); err != nil {
		return err
	}
	if files[walFile] <= 0 {
		if version, initialized, err = s.inspect(ctx, s.writer, len(migrations)); err != nil {
			return err
		}
	}
	if !initialized {
		if err := s.obtainKey(version); err != nil {
			return err
		}
	}

	if version == 0 {
		if _, err := s.writer.ExecContext(ctx, "PRAGMA auto_vacuum = INCREMENTAL; VACUUM"); err != nil {
			return dbError("set incremental auto-vacuum", err)
		}
	}

	if err := s.useWAL(ctx); err != nil {
		return err
	}
	if err := s.migrate(ctx, version, migrations); err != nil {
		return err
	}
	if err := view(ctx, s.writer, func(t *txn) error {
		var err error
		s.hasRRsetMeta, err = t.get("SELECT 1 FROM pragma_table_info('rrset') WHERE name = 'meta'", nil, new(int))
		if err != nil {
			return err
		}
		s.hasRecordGroups, err = t.get("SELECT 1 FROM pragma_table_info('change') WHERE name = 'group_created'", nil, new(int))
		return err
	}); err != nil {
		return err
	}
	if !initialized {
		if err := s.createServer(ctx); err != nil {
			return err
		}
	}
	s.reader, err = openPool(path, readers, false)
	if err != nil {
		return err
	}
	s.cleanSnapshotSpools()
	return nil
}

// inspect reads the version of the schema, the identity of the server and the check of the master key,
// and refuses a database that is not for this program or for this key. It returns whether the
// first start of the server had ended. known is the last version of the schema that the program has.
func (s *Store) inspect(ctx context.Context, db *sql.DB, known int) (version int, initialized bool, err error) {
	if version, err = schemaVersion(ctx, db, known); err != nil {
		return 0, false, fmt.Errorf("%s: %w", databaseFile, err)
	}
	if version > 0 {
		initialized, err = s.loadServer(ctx, db)
	}
	return version, initialized, err
}

// inspectLogged does the same when a crash left the write-ahead log behind. SQLite recovers the log,
// which may have pages that are newer than the ones of the file, or that are no longer good there:
// the database is what comes out of it, and the header to check is that one.
//
// It only reads. The last connection that can write moves the log into the file when it closes, so
// that a refusal would leave a damaged file without its log.
func (s *Store) inspectLogged(ctx context.Context, path string, files map[string]int64, known int) (version int, initialized bool, err error) {
	db, err := openPool(path, 1, false)
	if err != nil {
		return 0, false, err
	}
	var header []byte
	err = view(ctx, db, func(t *txn) error {
		_, err := t.get("SELECT substr(data, 1, ?) FROM sqlite_dbpage WHERE pgno = 1", []any{headerSize}, &header)
		return err
	})
	if err != nil {
		err = fmt.Errorf("%s, with %s: %w", databaseFile, walFile, err)
	} else {
		err = checkHeader(header)
	}
	if err == nil {
		version, initialized, err = s.inspect(ctx, db, known)
	}
	if closed := dbError("close the database", db.Close()); err == nil {
		err = closed
	}
	if _, before := files[shmFile]; err != nil && !before {
		_ = s.dir.remove(shmFile) // the index of the log, made again each time the log is recovered
	}
	return version, initialized, err
}

// leftoverName matches the files that only an interrupted start leaves behind: a key or a
// copy of the database still being written, what SQLite may keep next to the copy, and the file
// of explain.
var leftoverName = regexp.MustCompile(`^(` + regexp.QuoteMeta(masterKeyFile) + `|` + regexp.QuoteMeta(databaseFile) +
	`\.schema-[0-9]+|` + regexp.QuoteMeta(probeFile) + `)` + regexp.QuoteMeta(tmpSuffix) + `(-journal|-wal|-shm)?$`)

// databaseFiles are the files of the database, in the order in which they are examined.
var databaseFiles = []string{databaseFile, walFile, shmFile}

// prepareFiles removes what an interrupted start left half written and makes sure that the
// database exists, is a regular file that can be written and is closed to other users. SQLite
// gives the files it creates next to the database the mode of the database. It returns the size
// of each file of the database that was there.
//
// No connection to the database may exist yet, as readHeader opens the file: on POSIX systems,
// closing any descriptor of a file drops the locks that SQLite holds on it in this process. The
// lock of the folder sees to it that no other Store of this process has one either.
func (s *Store) prepareFiles() (map[string]int64, error) {
	// What refuses a file comes before the first change to any of them.
	files, sizes := map[string]fs.FileInfo{}, map[string]int64{}
	for _, name := range databaseFiles {
		info, err := s.dir.root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fileError("examine a file", err)
		}
		// The lock is on this folder: a link would lead to a database that it does not protect.
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s is not a regular file", ErrIO, name)
		}
		if err := s.dir.checkWritable(name, info); err != nil {
			return nil, err
		}
		files[name], sizes[name] = info, info.Size()
	}

	entries, err := s.dir.list()
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if isRestoreStageDir(name) {
			info, err := s.dir.root.Lstat(name)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fileError("inspect restore staging directory", err)
			}
			if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
				if err := s.dir.root.RemoveAll(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return nil, fileError("remove restore staging directory", err)
				}
			}
			continue
		}
		if leftoverName.MatchString(name) {
			if err := s.dir.remove(name); err != nil {
				return nil, err
			}
		}
		if copyName.MatchString(name) {
			s.restrictCopy(entry)
		}
	}
	for _, name := range databaseFiles {
		info, found := files[name]
		if !found {
			continue
		}
		opened, err := s.dir.restrict(name, info)
		if err != nil {
			return nil, err
		}
		if opened {
			s.warnOpened(name)
		}
	}
	switch _, found := sizes[databaseFile]; {
	// SQLite takes a file of one byte for an empty one, and deletes the log of an empty database.
	case sizes[databaseFile] <= 1 && sizes[walFile] > 0:
		return nil, fmt.Errorf("%w: %s is missing or empty, but %s, with its last changes, is there; "+
			"put the database back, or move %[3]s away to start without data", ErrCorrupt, databaseFile, walFile)
	case !found:
		if err := s.dir.create(databaseFile, nil); err != nil {
			return nil, err
		}
		return sizes, s.dir.sync()
	case sizes[walFile] > 0:
		return sizes, nil // see inspectLogged
	}
	header, err := s.dir.readHeader()
	if err != nil {
		return nil, err
	}
	return sizes, checkHeader(header)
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
func (s *Store) loadServer(ctx context.Context, db *sql.DB) (bool, error) {
	var identity, check []byte
	var found bool
	err := view(ctx, db, func(t *txn) (err error) {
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
	switch err := s.currentKeys().verify(check); {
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

func (s *Store) useKey(master []byte, opened bool) error {
	defer clear(master)
	if opened {
		s.warn("%s could be read by other users; its mode is now 0600. If someone may have read it, "+
			"replace the secrets of this server", masterKeyFile)
	}
	kr, err := newKeyring(master)
	if err != nil {
		return err
	}
	s.keyMu.Lock()
	s.keys = kr
	s.keyMu.Unlock()
	return nil
}

// currentKeys returns the active keyring under s.keyMu.RLock().
func (s *Store) currentKeys() *keyring {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	return s.keys
}

// txnKeys returns the keyring bound to t, falling back to the store's current keyring.
func (s *Store) txnKeys(t *txn) *keyring {
	if t != nil && t.keys != nil {
		return t.keys
	}
	return s.currentKeys()
}

// createServer draws the identity of a new server and ties the database to the master key.
func (s *Store) createServer(ctx context.Context) error {
	identity := make([]byte, 8)
	for s.id == 0 {
		_, _ = rand.Read(identity) // never fails: the program ends if the system has no random source
		s.id = ServerID(binary.BigEndian.Uint64(identity))
	}
	check := s.currentKeys().check
	return s.write(ctx, func(t *txn) error {
		_, err := t.exec("INSERT INTO server (one, identity, key_check) VALUES (1, ?, ?)", identity, check[:])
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
func (s *Store) ServerID() ServerID {
	s.syncStateMu.RLock()
	defer s.syncStateMu.RUnlock()
	return s.id
}

func (s *Store) setServerID(id ServerID) {
	s.syncStateMu.Lock()
	defer s.syncStateMu.Unlock()
	s.id = id
}

// drawServerID returns a random non-zero server identity not present in avoid.
func drawServerID(avoid map[ServerID]struct{}) ServerID {
	buf := make([]byte, 8)
	for {
		_, _ = rand.Read(buf) // never fails: the program ends if the system has no random source
		id := ServerID(binary.BigEndian.Uint64(buf))
		if id == 0 {
			continue
		}
		if _, taken := avoid[id]; !taken {
			return id
		}
	}
}

func (s *Store) loadSyncState(ctx context.Context) error {
	var groupID []byte
	var done bool
	err := s.view(ctx, func(t *txn) error {
		found, err := t.get("SELECT group_id, first_copy_done FROM server WHERE one = 1", nil, &groupID, &done)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: the server row is missing", ErrCorrupt)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(groupID) != 0 && len(groupID) != GroupIDSize {
		return fmt.Errorf("%w: the group identity has %d bytes", ErrCorrupt, len(groupID))
	}
	s.setGroupID(groupID)
	s.firstCopyDone.Store(done)
	return nil
}

func (s *Store) setGroupID(id []byte) {
	s.syncStateMu.Lock()
	defer s.syncStateMu.Unlock()
	if len(id) == 0 {
		s.groupID = nil
		return
	}
	s.groupID = bytes.Clone(id)
}

// GroupID returns a copy of the synchronization group identity and whether one is set.
func (s *Store) GroupID() ([]byte, bool) {
	s.syncStateMu.RLock()
	defer s.syncStateMu.RUnlock()
	if len(s.groupID) == 0 {
		return nil, false
	}
	return bytes.Clone(s.groupID), true
}

// InitGroup initializes or verifies the synchronization group identity (specs/008).
// If groupID is empty and no group identity is stored yet, 16 random bytes are drawn and persisted.
// If a group identity is already stored, an empty or matching groupID is a no-op and returns the
// stored identity; a different groupID fails with ErrWrongGroup.
func (s *Store) InitGroup(ctx context.Context, groupID []byte) ([]byte, error) {
	if len(groupID) != 0 && len(groupID) != GroupIDSize {
		return nil, fmt.Errorf("group identity: expected %d bytes, got %d: %w", GroupIDSize, len(groupID), ErrHeader)
	}
	var out []byte
	err := s.update(ctx, func(t *txn) error {
		var existing []byte
		found, err := t.get("SELECT group_id FROM server WHERE one = 1", nil, &existing)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: the server row is missing", ErrCorrupt)
		}
		if len(existing) != 0 {
			if len(existing) != GroupIDSize {
				return fmt.Errorf("%w: the group identity has %d bytes", ErrCorrupt, len(existing))
			}
			if len(groupID) != 0 && !bytes.Equal(existing, groupID) {
				return ErrWrongGroup
			}
			out = bytes.Clone(existing)
			t.confirmed = func() { s.setGroupID(out) }
			return nil
		}
		chosen := bytes.Clone(groupID)
		if len(chosen) == 0 {
			chosen = make([]byte, GroupIDSize)
			var zero [GroupIDSize]byte
			for bytes.Equal(chosen, zero[:]) {
				_, _ = rand.Read(chosen)
			}
		}
		if _, err := t.exec("UPDATE server SET group_id = ? WHERE one = 1", chosen); err != nil {
			return err
		}
		out = bytes.Clone(chosen)
		t.confirmed = func() { s.setGroupID(out) }
		return nil
	})
	if err != nil {
		return nil, err
	}
	return bytes.Clone(out), nil
}

// FirstCopyDone reports whether this server has completed its initial copy (specs/008).
func (s *Store) FirstCopyDone() bool { return s.firstCopyDone.Load() }

// MarkFirstCopyDone persists that this server has completed its initial copy.
func (s *Store) MarkFirstCopyDone(ctx context.Context) error {
	return s.update(ctx, func(t *txn) error {
		if _, err := t.exec("UPDATE server SET first_copy_done = 1 WHERE one = 1"); err != nil {
			return err
		}
		t.confirmed = func() { s.firstCopyDone.Store(true) }
		return nil
	})
}

// ResetIdentityForNewGroup assigns a fresh random ServerID that does not collide with any
// origin already in the database, clears the synchronization group_id so the server starts a
// brand-new group, marks first_copy_done = 1, removes old group server records (KindServer),
// and clears local operational state (access_log, local_switch, dnssec_wait) while preserving
// all zones, RRsets, DNSSEC keys and state (keeping the same DS), accounts, permissions,
// tokens and TSIG keys (specs/015).
func (s *Store) ResetIdentityForNewGroup(ctx context.Context) (ServerID, error) {
	var newID ServerID
	err := s.update(ctx, func(t *txn) error {
		avoid := map[ServerID]struct{}{s.ServerID(): {}}
		if err := t.each("SELECT server FROM origin", nil, func(scan func(...any) error) error {
			var id ServerID
			if err := scan(&id); err != nil {
				return err
			}
			avoid[id] = struct{}{}
			return nil
		}); err != nil {
			return err
		}
		if err := t.each("SELECT DISTINCT origin FROM batch", nil, func(scan func(...any) error) error {
			var id ServerID
			if err := scan(&id); err != nil {
				return err
			}
			avoid[id] = struct{}{}
			return nil
		}); err != nil {
			return err
		}
		newID = drawServerID(avoid)
		if _, err := t.exec("UPDATE server SET identity = ?, group_id = NULL, first_copy_done = 1 WHERE one = 1", newID.bytes()); err != nil {
			return err
		}
		// Remove old group members and local operational state (specs/015).
		for _, stmt := range []string{
			"DELETE FROM item WHERE kind = 'server'",
			"DELETE FROM reserve WHERE kind = 'server'",
			"DELETE FROM access_log",
			"DELETE FROM local_switch",
			"DELETE FROM dnssec_wait",
		} {
			if _, err := t.exec(stmt); err != nil {
				return err
			}
		}
		t.confirmed = func() {
			s.setServerID(newID)
			s.setGroupID(nil)
			s.firstCopyDone.Store(true)
			if s.ttl != nil {
				s.ttl.mu.Lock()
				clear(s.ttl.zones)
				s.ttl.mu.Unlock()
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return newID, nil
}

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
	return view(ctx, s.reader, s.inTurn(func(t *txn) error {
		if err := s.bindViewKeys(t); err != nil {
			return err
		}
		return fn(t)
	}))
}

// inTurn makes fn wait for its turn. A transaction at work keeps a processor busy, and Go gives none the preference: an
// answer of DNS that comes while all of them are busy may wait 10 ms for each one that is ahead of it. So the transactions leave
// one processor to DNS and another to the garbage collector. What comes after fn, such as the wait for the disk of a
// commit, is out of the turn. See also endTurn.
func (s *Store) inTurn(fn func(*txn) error) func(*txn) error {
	return func(t *txn) error {
		select {
		case s.turns <- struct{}{}:
			begin := time.Now()
			defer func() { s.endTurn(time.Since(begin)) }()
			return fn(t)
		case <-t.ctx.Done():
			return t.fail(t.ctx.Err())
		}
	}
}

// maxRest is for a transaction that took long, as with many sets. It also takes long when the machine is busy with something else,
// and the next ones are then late enough.
const maxRest = 10 * time.Millisecond

// endTurn ends the turn of a transaction that worked for so long. When there is only one turn, there is about one processor for
// everything, and a container may use it for 100 ms in each 100 ms, with all that runs at the same time: if the transactions
// follow each other, what is beside them goes over that, and the system stops the whole server until the next 100 ms, DNS too.
// So the turn then only comes back after a rest, and the usual transactions, of some ms, work for at most half of the time. The one that
// ended does not wait for it, and neither does anybody when the next one comes later.
func (s *Store) endTurn(worked time.Duration) {
	if rest := min(worked, maxRest); cap(s.turns) == 1 && rest > 0 {
		time.AfterFunc(rest, func() { <-s.turns })
		return
	}
	<-s.turns
}

// outOfTurn gives back the turn of a transaction, for what reads the store or takes long in the middle of it, and returns the
// function that takes one again. It does not give up when the context ends: who has the turns gives them back.
func (s *Store) outOfTurn() (back func()) {
	<-s.turns
	return func() { s.turns <- struct{}{} }
}

// update runs fn in the only writing transaction and commits it. See write for what an error
// means. fn must not call the store.
func (s *Store) update(ctx context.Context, fn func(*txn) error) error {
	done, err := s.operation()
	if err != nil {
		return err
	}
	defer done()
	return s.write(ctx, s.inTurn(fn))
}

// rehearse runs fn in the only writing transaction, as update does, and then undoes it. It is refused with the
// writes: what fn writes may reach the write-ahead log, where a commit of unknown result may be.
func (s *Store) rehearse(ctx context.Context, fn func(*txn) error) error {
	done, err := s.operation()
	if err != nil {
		return err
	}
	defer done()
	return transactWith(ctx, s.writer, s.WritesStopped, func(own context.Context, conn *sql.Conn) (*keyring, *sql.Tx, error) {
		tx, err := conn.BeginTx(own, nil)
		if err != nil {
			return nil, nil, err
		}
		return s.currentKeys(), tx, nil
	}, s.inTurn(fn), func(*sql.Tx) error { return nil })
}

// WALCheckpoint runs a SQLite WAL truncate checkpoint on the writer connection and reports
// whether an active reader prevented full truncation (busy != 0), the total number of WAL
// frames (logFrames), and how many frames were checkpointed. It is refused once writes are
// stopped (ErrWritesStopped) so a write-ahead log containing a commit of unknown result is
// never truncated.
func (s *Store) WALCheckpoint(ctx context.Context) (busy, logFrames, checkpointed int, err error) {
	done, err := s.operation()
	if err != nil {
		return 0, 0, 0, err
	}
	defer done()
	conn, err := s.writer.Conn(ctx)
	if err != nil {
		return 0, 0, 0, dbError("connect to the database", err)
	}
	defer func() { _ = conn.Close() }()
	if err := s.WritesStopped(); err != nil {
		return 0, 0, 0, err
	}
	if err := conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed); err != nil {
		return 0, 0, 0, dbError("checkpoint the write-ahead log", err)
	}
	return busy, logFrames, checkpointed, nil
}

// incrementalVacuum reclaims up to pages freelist pages when the database uses
// PRAGMA auto_vacuum = INCREMENTAL; it is a harmless no-op on databases with auto_vacuum = NONE.
func (s *Store) incrementalVacuum(ctx context.Context, pages int) error {
	if pages <= 0 {
		return nil
	}
	done, err := s.operation()
	if err != nil {
		return err
	}
	defer done()
	conn, err := s.writer.Conn(ctx)
	if err != nil {
		return dbError("connect to the database", err)
	}
	defer func() { _ = conn.Close() }()
	if err := s.WritesStopped(); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", pages)); err != nil {
		return dbError("reclaim free database pages", err)
	}
	return nil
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
