package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"

	sqlite3 "modernc.org/sqlite/lib"
)

// openPool returns connections to the database at path, at most conns at a time. The file
// must exist. Every connection gets the same settings, also one opened again later. The ones that are
// not of a writer change nothing in the database, nor when they close: they leave the log as it is.
func openPool(path string, conns int, writer bool) (*sql.DB, error) {
	pragmas := []string{
		// Nothing but this process should hold the file; a person with the sqlite3 tool may.
		"busy_timeout(5000)",
		// With the write-ahead log, FULL syncs the log at each commit: a confirmed
		// transaction survives a power failure. NORMAL would not.
		"synchronous(FULL)",
		"foreign_keys(ON)",
		// Temporary data never goes to a file outside the data folder.
		"temp_store(MEMORY)",
		// After a large transaction, the log shrinks back at the next checkpoint.
		"journal_size_limit(16777216)",
		// Do not run functions named by a damaged or forged schema, and check each page read.
		"trusted_schema(OFF)",
		"cell_size_check(ON)",
	}
	query := url.Values{
		"mode":       {"ro"},
		"_defensive": {"1"},
		"_dqs":       {"0"},
		"_error_rc":  {"1"},
	}
	if writer {
		// Take the write lock at BEGIN, never halfway through.
		query.Set("_txlock", "immediate")
		query.Set("mode", "rw") // never create the file: its mode would not be ours
	} else {
		pragmas = append(pragmas, "query_only(ON)")
	}
	query["_pragma"] = pragmas
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: query.Encode()}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, dbError("open the database", err)
	}
	db.SetMaxOpenConns(conns)
	db.SetMaxIdleConns(conns)
	return db, nil
}

// txn is a transaction in progress. After a statement fails, every later one fails with the
// same error and the transaction cannot be committed. This is not only for convenience: on
// some errors, such as a full disk, SQLite rolls the transaction back by itself, and a later
// statement would run, and be kept, outside any transaction.
type txn struct {
	ctx    context.Context
	tx     *sql.Tx
	keys   *keyring
	failed error
	// statements has the queries already run. From the second time on, each one is kept
	// prepared until the transaction ends: reading its text takes as long as running it.
	statements map[string]*sql.Stmt
	// confirmed, if there is one, runs once the transaction is committed, and before any other
	// writing transaction begins. It does not run when the result of the commit is unknown.
	confirmed func()
}

// runner is what runs a query: the transaction, or a statement that has its text.
type runner struct {
	tx   *sql.Tx
	stmt *sql.Stmt
}

func (r runner) exec(ctx context.Context, query string, args []any) (sql.Result, error) {
	if r.stmt != nil {
		return r.stmt.ExecContext(ctx, args...)
	}
	return r.tx.ExecContext(ctx, query, args...)
}

func (r runner) query(ctx context.Context, query string, args []any) (*sql.Rows, error) {
	if r.stmt != nil {
		return r.stmt.QueryContext(ctx, args...)
	}
	return r.tx.QueryContext(ctx, query, args...)
}

func (t *txn) runner(query string) (runner, error) {
	stmt, again := t.statements[query]
	if again && stmt == nil {
		var err error
		// The end of the transaction closes it.
		if stmt, err = t.tx.PrepareContext(t.ctx, query); err != nil {
			return runner{}, err
		}
	}
	if t.statements == nil {
		t.statements = map[string]*sql.Stmt{}
	}
	t.statements[query] = stmt
	return runner{t.tx, stmt}, nil
}

// fail records the first error of the transaction.
func (t *txn) fail(err error) error {
	if err != nil && t.failed == nil {
		t.failed = dbError("database", err)
	}
	return t.failed
}

// exec runs one or more statements that return no rows.
func (t *txn) exec(query string, args ...any) (sql.Result, error) {
	if t.failed != nil {
		return nil, t.failed
	}
	r, err := t.runner(query)
	if err != nil {
		return nil, t.fail(err)
	}
	result, err := r.exec(t.ctx, query, args)
	return result, t.fail(err)
}

// get reads the first row of a query into dest, and returns whether there was one.
func (t *txn) get(query string, args []any, dest ...any) (bool, error) {
	found := false
	err := t.each(query, args, func(scan func(...any) error) error {
		found = true
		if err := scan(dest...); err != nil {
			return t.fail(err)
		}
		return errStop
	})
	if errors.Is(err, errStop) {
		err = nil
	}
	return found && err == nil, err
}

// errStop, returned by the function of each, means that it wants no more rows.
var errStop = errors.New("stop")

// each runs a query and calls row for each of its rows, with the function that reads it.
func (t *txn) each(query string, args []any, row func(scan func(dest ...any) error) error) error {
	if t.failed != nil {
		return t.failed
	}
	r, err := t.runner(query)
	if err != nil {
		return t.fail(err)
	}
	rows, err := r.query(t.ctx, query, args)
	if err != nil {
		return t.fail(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := row(rows.Scan); err != nil {
			return err
		}
	}
	return t.fail(rows.Err())
}

// view runs fn in a transaction that reads a single state of the database.
func view(ctx context.Context, db *sql.DB, fn func(*txn) error) error {
	return transact(ctx, db, func() error { return nil }, fn, func(*sql.Tx) error { return nil })
}

// viewTx runs fn in a read transaction whose WAL snapshot is bound atomically to the active
// keyring under s.keyMu.RLock(), so concurrent RotateMasterKey never causes a key/snapshot mismatch.
func (s *Store) viewTx(ctx context.Context, fn func(*txn) error) error {
	return transactWith(ctx, s.reader, func() error { return nil }, func(own context.Context, conn *sql.Conn) (*keyring, *sql.Tx, error) {
		s.keyMu.RLock()
		defer s.keyMu.RUnlock()
		tx, err := conn.BeginTx(own, nil)
		if err != nil {
			return nil, nil, err
		}
		var dummy int
		if qerr := tx.QueryRowContext(own, "SELECT 1 FROM sqlite_master LIMIT 1").Scan(&dummy); qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			_ = tx.Rollback()
			return nil, nil, qerr
		}
		return s.keys, tx, nil
	}, fn, func(*sql.Tx) error { return nil })
}

// write runs fn in a transaction and commits it. When it returns nil, all the changes are on
// disk. When it returns an error, none of them is visible, and none will be after a restart,
// except when the error wraps ErrCommitUnknown: then they may come back, always all together.
func (s *Store) write(ctx context.Context, fn func(*txn) error) error {
	return transactWith(ctx, s.writer, s.WritesStopped, func(own context.Context, conn *sql.Conn) (*keyring, *sql.Tx, error) {
		tx, err := conn.BeginTx(own, nil)
		if err != nil {
			return nil, nil, err
		}
		return s.currentKeys(), tx, nil
	}, fn, func(tx *sql.Tx) error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("undone before the commit: %w", err)
		}
		return s.commit(tx)
	})
}

// commit confirms a transaction. If it cannot tell whether the changes will be there after a
// restart, it stops the writes of the store: SQLite has put the transaction aside and goes on
// as if it had never been, but a restart after a crash may find it whole in the write-ahead
// log. Writing more would hide that.
func (s *Store) commit(tx *sql.Tx) error {
	err := tx.Commit()
	switch primaryCode(err) {
	case sqlite3.SQLITE_FULL, sqlite3.SQLITE_CONSTRAINT:
		// Known: nothing was confirmed. The record that confirms a transaction is the last
		// thing written to the log; a full disk cut it, or something before it, short. A
		// constraint checked at the end is refused before anything is written. A sync that
		// fails for lack of space has another code, and an unknown result.
		return dbError("commit", err)
	}
	if err == nil {
		return nil
	}
	stopped := fmt.Errorf("%w; the cause was: %s", ErrWritesStopped, err.Error())
	s.stopped.Store(&stopped)
	return fmt.Errorf("%w: %w", ErrCommitUnknown, dbError("commit", err))
}

// transact runs fn in a transaction, which commit ends, and rolls back what is not committed.
// ready may refuse the transaction before it starts; it runs when no other transaction is in
// progress on the same connection.
//
// ctx limits the waits for the connection and for the lock of the database, and the statements;
// once the transaction began, it does not depend on ctx. Otherwise database/sql would roll it back
// on its own when ctx ends, and the caller would get, depending on who comes first, an error that
// does not say why; and the driver would give the error of ctx in place of the one of a commit that
// failed meanwhile.
func transact(ctx context.Context, db *sql.DB, ready func() error, fn func(*txn) error, commit func(*sql.Tx) error) error {
	return transactWith(ctx, db, ready, nil, fn, commit)
}

func transactWith(
	ctx context.Context,
	db *sql.DB,
	ready func() error,
	begin func(own context.Context, conn *sql.Conn) (*keyring, *sql.Tx, error),
	fn func(*txn) error,
	commit func(*sql.Tx) error,
) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return dbError("connect to the database", err)
	}
	defer func() { _ = conn.Close() }() // gives the connection back
	if err := ready(); err != nil {
		return err
	}
	// own is the context of the transaction. It follows ctx only until unlink.
	own, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel() // after the transaction ended
	unlink := context.AfterFunc(ctx, cancel)
	var keys *keyring
	var tx *sql.Tx
	if begin != nil {
		keys, tx, err = begin(own, conn)
	} else {
		tx, err = conn.BeginTx(own, nil)
	}
	if !unlink() && (err == nil || errors.Is(err, context.Canceled)) {
		if err == nil { // ctx ended right after it began
			_ = tx.Rollback()
		}
		err = ctx.Err() // which says whether it was the deadline
	}
	if err != nil {
		return dbError("begin a transaction", err)
	}
	// After a commit this does nothing. It also runs if fn panics. After an error that made
	// SQLite roll back by itself, it fails, with nothing left to undo.
	defer func() { _ = tx.Rollback() }()

	t := &txn{ctx: ctx, tx: tx, keys: keys}
	if err := fn(t); err != nil {
		return err
	}
	if t.failed != nil {
		return t.failed
	}
	if err := commit(tx); err != nil {
		return err
	}
	if t.confirmed != nil {
		t.confirmed()
	}
	return nil
}
