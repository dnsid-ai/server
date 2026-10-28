// Package journal is the pending-entry journal on SQLite: the file
// journal.db beside the store under the data directory, on the store's
// pure-Go driver. The server opens it; it is not a replaceable part, so
// no configuration names it.
package journal

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"modernc.org/sqlite" // registers the "sqlite" driver
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/dnsid-ai/server/registry"
)

// File is the journal's file name under the data directory.
const File = "journal.db"

// migrations is the schema as a sequence of steps, applied past the
// database's user_version; a step is appended, never edited. The primary
// key on fqdn is what keeps one unfinished entry per stream.
var migrations = []string{
	`CREATE TABLE pending_entries (
		fqdn       TEXT PRIMARY KEY NOT NULL,
		type       TEXT NOT NULL,
		entry      BLOB NOT NULL,
		from_size  INTEGER NOT NULL,
		marked_at  TEXT NOT NULL,
		attempts   INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT ''
	)`,
	// The highest index a finished entry recorded.
	`CREATE TABLE meta (
		key   TEXT PRIMARY KEY NOT NULL,
		value INTEGER NOT NULL
	)`,
}

// The one meta row: the highest finished index.
const highestIndexKey = "highest_index"

// Journal is a registry.Journal on one SQLite database, on a single
// connection as the store is.
type Journal struct {
	db *sql.DB
}

var _ registry.Journal = (*Journal)(nil)

// Open opens the journal at path, creating it when absent, takes an
// exclusive lock on it until Close, and brings its schema up to date. A
// file another process holds open is an error naming it, so a second
// server on the same volume fails to start.
func Open(path string) (*Journal, error) {
	// Every connection the pool opens is in exclusive mode, so one that
	// replaces a discarded connection takes the lock again on its next
	// write, or fails with SQLITE_BUSY when another process holds it.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=locking_mode(EXCLUSIVE)")
	if err != nil {
		return nil, fmt.Errorf("journal: open %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	if err := lock(context.Background(), db); err != nil {
		_ = db.Close()
		var busy *sqlite.Error
		if errors.As(err, &busy) && busy.Code()&0xff == sqlite3.SQLITE_BUSY {
			return nil, fmt.Errorf("journal: %s is in use by another server process: %w", path, err)
		}
		return nil, fmt.Errorf("journal: open %s: %w", path, err)
	}
	if err := migrate(context.Background(), db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("journal: migrate %s: %w", path, err)
	}
	return &Journal{db: db}, nil
}

// Close releases the database.
func (j *Journal) Close() error {
	return j.db.Close()
}

// lock takes the exclusive lock with a write transaction; in exclusive
// locking mode SQLite then holds it until the connection closes.
func lock(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `BEGIN EXCLUSIVE`); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, `COMMIT`)
	return err
}

func migrate(ctx context.Context, db *sql.DB) error {
	var version int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version > len(migrations) {
		return fmt.Errorf("schema version %d is newer than this server's %d", version, len(migrations))
	}
	for i := version; i < len(migrations); i++ {
		if err := applyMigration(ctx, db, i); err != nil {
			return fmt.Errorf("step %d: %w", i+1, err)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, i int) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err = tx.ExecContext(ctx, migrations[i]); err != nil {
		return err
	}
	// PRAGMA takes no placeholder; the value is an int of ours.
	if _, err = tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
		return err
	}
	return tx.Commit()
}

const columns = `fqdn, type, entry, from_size, marked_at, attempts, last_error`

// Put implements registry.Journal.
func (j *Journal) Put(ctx context.Context, e *registry.PendingEntry) error {
	ctx = uncancelled(ctx)
	if e.FromSize > math.MaxInt64 {
		return fmt.Errorf("journal: log size %d does not fit", e.FromSize)
	}
	res, err := j.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO pending_entries (`+columns+`) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		e.FQDN, string(e.Type), e.Entry, int64(e.FromSize), e.MarkedAt.UTC().Format(time.RFC3339Nano), e.Attempts, e.LastError)
	if err != nil {
		return fmt.Errorf("journal: put %s: %w", e.FQDN, err)
	}
	return oneRow(res, registry.ErrPendingEntryExists)
}

// Get implements registry.Journal.
func (j *Journal) Get(ctx context.Context, fqdn string) (*registry.PendingEntry, error) {
	ctx = uncancelled(ctx)
	e, err := scan(j.db.QueryRowContext(ctx, `SELECT `+columns+` FROM pending_entries WHERE fqdn = ?`, fqdn))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, registry.ErrNoPendingEntry
	}
	if err != nil {
		return nil, fmt.Errorf("journal: get %s: %w", fqdn, err)
	}
	return e, nil
}

// List implements registry.Journal.
func (j *Journal) List(ctx context.Context) ([]*registry.PendingEntry, error) {
	ctx = uncancelled(ctx)
	rows, err := j.db.QueryContext(ctx, `SELECT `+columns+` FROM pending_entries ORDER BY fqdn`)
	if err != nil {
		return nil, fmt.Errorf("journal: list: %w", err)
	}
	defer rows.Close()
	var list []*registry.PendingEntry
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("journal: list: %w", err)
		}
		list = append(list, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("journal: list: %w", err)
	}
	return list, nil
}

// Delete implements registry.Journal.
func (j *Journal) Delete(ctx context.Context, fqdn string) error {
	ctx = uncancelled(ctx)
	if _, err := j.db.ExecContext(ctx, `DELETE FROM pending_entries WHERE fqdn = ?`, fqdn); err != nil {
		return fmt.Errorf("journal: delete %s: %w", fqdn, err)
	}
	return nil
}

// RecordAttempt implements registry.Journal.
func (j *Journal) RecordAttempt(ctx context.Context, fqdn string, cause error) error {
	ctx = uncancelled(ctx)
	message := "unknown error"
	if cause != nil {
		message = cause.Error()
	}
	res, err := j.db.ExecContext(ctx, `UPDATE pending_entries SET attempts = attempts + 1, last_error = ? WHERE fqdn = ?`, message, fqdn)
	if err != nil {
		return fmt.Errorf("journal: record an attempt for %s: %w", fqdn, err)
	}
	return oneRow(res, registry.ErrNoPendingEntry)
}

// Complete implements registry.Journal: the delete and the highest index
// change in one transaction.
func (j *Journal) Complete(ctx context.Context, fqdn string, index uint64) (err error) {
	ctx = uncancelled(ctx)
	if index > math.MaxInt64 {
		return fmt.Errorf("journal: log index %d does not fit", index)
	}
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("journal: complete %s: %w", fqdn, err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err = tx.ExecContext(ctx, `DELETE FROM pending_entries WHERE fqdn = ?`, fqdn); err != nil {
		return fmt.Errorf("journal: complete %s: %w", fqdn, err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = max(value, excluded.value)`, highestIndexKey, int64(index)); err != nil {
		return fmt.Errorf("journal: complete %s: %w", fqdn, err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("journal: complete %s: %w", fqdn, err)
	}
	return nil
}

// HighestIndex implements registry.Journal.
func (j *Journal) HighestIndex(ctx context.Context) (uint64, bool, error) {
	ctx = uncancelled(ctx)
	var index int64
	err := j.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, highestIndexKey).Scan(&index)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("journal: highest index: %w", err)
	}
	return uint64(index), true, nil
}

// uncancelled is ctx without its cancellation. A cancelled query
// interrupts SQLite, and the driver then discards the connection and
// the exclusive lock it holds, so a journal write always runs to its end.
func uncancelled(ctx context.Context) context.Context {
	return context.WithoutCancel(ctx)
}

func oneRow(res sql.Result, missing error) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("journal: rows affected: %w", err)
	}
	if n == 0 {
		return missing
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scan(s scanner) (*registry.PendingEntry, error) {
	var (
		e        registry.PendingEntry
		typ      string
		fromSize int64
		markedAt string
	)
	if err := s.Scan(&e.FQDN, &typ, &e.Entry, &fromSize, &markedAt, &e.Attempts, &e.LastError); err != nil {
		return nil, err
	}
	at, err := time.Parse(time.RFC3339Nano, markedAt)
	if err != nil {
		return nil, fmt.Errorf("marked_at of %s: %w", e.FQDN, err)
	}
	e.Type, e.FromSize, e.MarkedAt = dnsidlog.LogEventType(typ), uint64(fromSize), at
	return &e, nil
}
