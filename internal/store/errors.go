package store

import (
	"errors"
	"fmt"
	"syscall"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Errors of the store, for errors.Is. The errors returned wrap one of these and say which
// file is concerned and, when there is one, the way out. None of them holds a secret.
var (
	// ErrInUse: another process holds the data folder.
	ErrInUse = errors.New("the data folder is in use by another udns-server process")
	// ErrClosed: the store was closed.
	ErrClosed = errors.New("the store is closed")
	// ErrNewerSchema: the database was written by a newer version of the program.
	ErrNewerSchema = errors.New("the database was written by a newer version of udns-server")
	// ErrNotOurs: the file is an SQLite database of some other program.
	ErrNotOurs = errors.New("the file is not a udns-server database")
	// ErrCorrupt: the database file is damaged, or is not an SQLite database. SQLite also says so
	// when the system fails to read the file (EIO), and the file itself may be good.
	ErrCorrupt = errors.New("the database is damaged")
	// ErrKeyMissing: the database has a master key, and the key file is not there.
	ErrKeyMissing = errors.New("the master key is missing")
	// ErrKeyInvalid: the content of the key file is not a master key.
	ErrKeyInvalid = errors.New("the master key file is not valid")
	// ErrKeyMismatch: the key file holds a valid key, of another database.
	ErrKeyMismatch = errors.New("the master key is not the one of this database")
	// ErrSecretDamaged: a secret of the database does not open with the master key, which was
	// already checked: its bytes changed, or belong to another item.
	ErrSecretDamaged = errors.New("a secret of the database is damaged or belongs to another item")
	// ErrFull: the disk, or the quota of the user, is full.
	ErrFull = errors.New("no space left for the database")
	// ErrIO: the database could not be read or written for any other reason.
	ErrIO = errors.New("the database could not be read or written")
	// ErrCommitUnknown: the disk failed while a transaction was being confirmed. Nobody sees
	// its changes now, but they may be there, all of them or none, after the server restarts.
	// Whoever asked for the write must be told that its result is unknown.
	ErrCommitUnknown = errors.New("the result of the write is unknown until the server restarts")
	// ErrWritesStopped: a write was refused, and changed nothing, because an earlier one ended
	// in ErrCommitUnknown. Reads go on. Only a restart ends this state.
	ErrWritesStopped = errors.New("the database accepts no writes until the server restarts")
	// ErrWrongGroup: the server already belongs to a different synchronization group (specs/008).
	ErrWrongGroup = errors.New("the server belongs to another synchronization group")
	// ErrSnapshot: a snapshot chunk sequence is incomplete, out of order, or malformed.
	ErrSnapshot = errors.New("invalid snapshot")
	// ErrInvalidCursor: a pagination cursor is malformed or out of range.
	ErrInvalidCursor = errors.New("invalid cursor")
	// ErrInvalidSwitch: a switch name, state or duration violates specs/004 or specs/014.
	ErrInvalidSwitch = errors.New("invalid switch setting")
	// ErrInvalidInput: an operational log entry or filter parameter is invalid.
	ErrInvalidInput = errors.New("invalid input")
	// ErrAutoPTRWithDNSSEC is retained for API compatibility while D-0072 allows Auto-PTR
	// and $GENERATE to coexist with DNSSEC via on-the-fly signing and RFC 4470 NSEC.
	ErrAutoPTRWithDNSSEC = errors.New("auto-PTR cannot be enabled on a zone with DNSSEC")
	// ErrGenerateLimit: a zone or named view has reached dns.MaxGenerateRulesPerZone (128) rules (specs/023 §1).
	ErrGenerateLimit = fmt.Errorf("a zone or view may have at most %d $GENERATE rules", dns.MaxGenerateRulesPerZone)
	// ErrDisableApex: apex SOA and NS records cannot be disabled.
	ErrDisableApex = errors.New("apex SOA and NS records cannot be disabled")
	// ErrZoneAliasCycle: zone alias or template cannot reference itself or form a cycle.
	ErrZoneAliasCycle = errors.New("zone alias or template cannot reference itself or form a cycle")
	// ErrStaleSecondary: the secondary zone was deleted, changed kind, or rotated its catalog UID before a refresh completed.
	ErrStaleSecondary = errors.New("secondary zone configuration changed or was removed")
	// ErrGroupInUse: deleting a Record Group still attached to one or more zones or views without force (specs/021 §5).
	ErrGroupInUse = errors.New("record group is still attached to one or more zones")
	// ErrTooManyRecordGroups: a zone or named view lists more than dns.MaxRecordGroupsPerTarget Record Groups (specs/021 §2).
	ErrTooManyRecordGroups = fmt.Errorf("a zone or view may attach at most %d record groups", dns.MaxRecordGroupsPerTarget)
	// ErrDuplicateRecordGroup: a zone or named view lists the same Record Group more than once.
	ErrDuplicateRecordGroup = errors.New("duplicate record group in record_groups list")
	// ErrAliasReadOnly: alias_of zones cannot attach Record Groups (specs/021 §2).
	ErrAliasReadOnly = errors.New("alias zones cannot attach record groups")
)

// GroupInUseError wraps ErrGroupInUse and reports the total number of attached zones/views
// together with the subset visible to the caller (specs/021 §5, D-0067).
type GroupInUseError struct {
	Group      string
	TotalZones int
	Zones      []Key
}

func (e *GroupInUseError) Error() string {
	return fmt.Sprintf("record group %q is attached to %d zone(s)/view(s): %v", e.Group, e.TotalZones, ErrGroupInUse)
}

func (e *GroupInUseError) Unwrap() error { return ErrGroupInUse }

// dbError says what was being done when err happened, and adds the kind of the error when
// SQLite gave a code that has one. A nil err stays nil.
func dbError(op string, err error) error {
	if err == nil {
		return nil
	}
	switch primaryCode(err) {
	case sqlite3.SQLITE_FULL:
		return fmt.Errorf("%s: %w: %w", op, ErrFull, err)
	case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB:
		return fmt.Errorf("%s: %w: %w", op, ErrCorrupt, err)
	case sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_READONLY, sqlite3.SQLITE_PERM,
		sqlite3.SQLITE_BUSY, sqlite3.SQLITE_PROTOCOL:
		return fmt.Errorf("%s: %w: %w", op, ErrIO, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// primaryCode returns the code that SQLite gave to a failure, without the byte that details
// it, or SQLITE_OK if the error is not from SQLite.
func primaryCode(err error) int {
	var sqliteErr *sqlite.Error
	if !errors.As(err, &sqliteErr) {
		return sqlite3.SQLITE_OK
	}
	return sqliteErr.Code() & 0xff
}

// fileError does the same for an error of the operating system on a file of the data folder.
func fileError(op string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return fmt.Errorf("%s: %w: %w", op, ErrFull, err)
	default:
		return fmt.Errorf("%s: %w: %w", op, ErrIO, err)
	}
}
