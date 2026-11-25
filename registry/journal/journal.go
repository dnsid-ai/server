// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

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
	"log/slog"
	"math"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"modernc.org/sqlite" // registers the "sqlite" driver
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/dnsid-ai/server/registry"
)

// File is the journal's file name under the data directory.
const File = "journal.db"

// schema is the journal's one schema, user_version 1. The primary key
// (fqdn, seq) keeps each agent's queue in order; meta holds the highest
// finished index.
const schema = `CREATE TABLE pending_entries (
	fqdn       TEXT NOT NULL,
	seq        INTEGER NOT NULL,
	type       TEXT NOT NULL,
	entry      BLOB NOT NULL,
	from_size  INTEGER NOT NULL,
	marked_at  INTEGER NOT NULL,
	attempts   INTEGER NOT NULL,
	last_error TEXT NOT NULL,
	PRIMARY KEY (fqdn, seq)
);
CREATE TABLE meta (
	key   TEXT PRIMARY KEY NOT NULL,
	value INTEGER NOT NULL
)`

// The one meta row: the highest finished index.
const highestIndexKey = "highest_index"

// Journal is a registry.Journal on one SQLite database, on a single
// connection as the store is.
type Journal struct {
	db     *sql.DB
	logger *slog.Logger
}

var _ registry.Journal = (*Journal)(nil)

// Open opens the journal at path, creating it when absent, takes an
// exclusive lock on it until Close, and creates its schema when new. A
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
	if err := checkSchema(context.Background(), db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("journal: schema of %s: %w", path, err)
	}
	return &Journal{db: db, logger: slog.Default()}, nil
}

// ApplyLogger sets the journal's logger, slog.Default until it is called.
// Call it before the journal is used.
func (j *Journal) ApplyLogger(logger *slog.Logger) { j.logger = logger }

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

// checkSchema creates the schema on a new journal and refuses one at any
// version but this server's.
func checkSchema(ctx context.Context, db *sql.DB) (err error) {
	var version int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version == 1 {
		return nil
	}
	if version != 0 {
		return fmt.Errorf("schema version %d, this server's is 1; a journal from before the first release cannot be opened, remove it", version)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err = tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `PRAGMA user_version = 1`); err != nil {
		return err
	}
	return tx.Commit()
}

const columns = `fqdn, seq, type, entry, from_size, marked_at, attempts, last_error`

// Put implements registry.Journal.
func (j *Journal) Put(ctx context.Context, e *registry.PendingEntry) error {
	if e.FromSize > math.MaxInt64 || e.Sequence > math.MaxInt64 {
		return fmt.Errorf("journal: log size %d or sequence %d does not fit", e.FromSize, e.Sequence)
	}
	res, err := j.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO pending_entries (`+columns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.FQDN, int64(e.Sequence), string(e.Type), e.Entry, int64(e.FromSize), e.MarkedAt.UnixNano(), e.Attempts, e.LastError)
	if err != nil {
		return fmt.Errorf("journal: put %s: %w", e.FQDN, err)
	}
	return oneRow(res, registry.ErrPendingEntryExists)
}

// Pending implements registry.Journal.
func (j *Journal) Pending(ctx context.Context, fqdn string) ([]*registry.PendingEntry, error) {
	queue, err := j.query(ctx, `SELECT `+columns+` FROM pending_entries WHERE fqdn = ? ORDER BY seq`, fqdn)
	if err != nil {
		return nil, fmt.Errorf("journal: pending %s: %w", fqdn, err)
	}
	return queue, nil
}

// List implements registry.Journal.
func (j *Journal) List(ctx context.Context) ([]*registry.PendingEntry, error) {
	list, err := j.query(ctx, `SELECT `+columns+` FROM pending_entries ORDER BY fqdn, seq`)
	if err != nil {
		return nil, fmt.Errorf("journal: list: %w", err)
	}
	return list, nil
}

func (j *Journal) query(ctx context.Context, query string, args ...any) ([]*registry.PendingEntry, error) {
	rows, err := j.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []*registry.PendingEntry{}
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, e)
	}
	return list, rows.Err()
}

// RecordAttempt implements registry.Journal.
func (j *Journal) RecordAttempt(ctx context.Context, fqdn string, seq uint64, cause error) error {
	message := "unknown error"
	if cause != nil {
		message = cause.Error()
	}
	res, err := j.db.ExecContext(ctx, `UPDATE pending_entries SET attempts = attempts + 1, last_error = ? WHERE fqdn = ? AND seq = ?`, message, fqdn, int64(seq))
	if err != nil {
		return fmt.Errorf("journal: record an attempt for %s: %w", fqdn, err)
	}
	return oneRow(res, registry.ErrNoPendingEntry)
}

// Complete implements registry.Journal: the delete and the highest index
// change in one transaction.
func (j *Journal) Complete(ctx context.Context, fqdn string, seq, index uint64) (err error) {
	if index > math.MaxInt64 || seq > math.MaxInt64 {
		return fmt.Errorf("journal: log index %d or sequence %d does not fit", index, seq)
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
	if _, err = tx.ExecContext(ctx, `DELETE FROM pending_entries WHERE fqdn = ? AND seq = ?`, fqdn, int64(seq)); err != nil {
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
		seq      int64
		fromSize int64
		markedAt int64
	)
	if err := s.Scan(&e.FQDN, &seq, &typ, &e.Entry, &fromSize, &markedAt, &e.Attempts, &e.LastError); err != nil {
		return nil, err
	}
	e.Sequence, e.Type, e.FromSize, e.MarkedAt = uint64(seq), dnsidlog.LogEventType(typ), uint64(fromSize), time.Unix(0, markedAt).UTC()
	return &e, nil
}
