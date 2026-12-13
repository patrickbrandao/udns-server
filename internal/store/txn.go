package store

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
)

// openPool returns connections to the database at path, at most conns at a time. The file
// must exist. Every connection gets the same settings, also one opened again later.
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
		"mode":       {"rw"}, // never create the file: its mode would not be ours
		"_defensive": {"1"},
		"_dqs":       {"0"},
		"_error_rc":  {"1"},
	}
	if writer {
		// Take the write lock at BEGIN, never halfway through.
		query.Set("_txlock", "immediate")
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
	failed error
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
	result, err := t.tx.ExecContext(t.ctx, query, args...)
	if err != nil {
		return nil, t.fail(err)
	}
	return result, nil
}

// get reads the first row of a query into dest, and returns whether there was one.
func (t *txn) get(query string, args []any, dest ...any) (bool, error) {
	if t.failed != nil {
		return false, t.failed
	}
	err := t.tx.QueryRowContext(t.ctx, query, args...).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, t.fail(err)
}

// view runs fn in a transaction that reads a single state of the database.
func view(ctx context.Context, db *sql.DB, fn func(*txn) error) error {
	return run(ctx, db, fn, false)
}

// update runs fn in a transaction and commits it. When it returns nil, all the changes are
// on disk. When it returns an error, none of them is visible; if the error came from the
// commit itself, a server that stops before its next write may find them after it restarts,
// always all of them together.
func update(ctx context.Context, db *sql.DB, fn func(*txn) error) error {
	return run(ctx, db, fn, true)
}

func run(ctx context.Context, db *sql.DB, fn func(*txn) error, commit bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return dbError("begin a transaction", err)
	}
	// After a commit this does nothing. It also runs if fn panics. After an error that made
	// SQLite roll back by itself, it fails, with nothing left to undo.
	defer func() { _ = tx.Rollback() }()

	t := &txn{ctx: ctx, tx: tx}
	if err := fn(t); err != nil {
		return err
	}
	if t.failed != nil {
		return t.failed
	}
	if !commit {
		return nil
	}
	return dbError("commit", tx.Commit())
}
