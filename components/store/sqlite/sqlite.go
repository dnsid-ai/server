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

// Package sqlite is the registry's Store on SQLite, through a pure-Go
// driver so the static binary stays static. It is the default store: a
// persistent deployment opens a file under the data directory and the
// local profile opens Memory, so the two differ by path and nothing else.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/dnsid-ai/server/components/store"
	"github.com/dnsid-ai/server/registry"
)

// Memory is the path that opens a database held in memory and dropped on
// Close. It is the local profile's store.
const Memory = ":memory:"

// Config is the sqlite block of the configuration file (ADR 0003). The
// composition root decodes the block into it and passes Path to Open.
type Config struct {
	// Path is the database file, or Memory. Empty means a file named by
	// the composition root under the data directory.
	Path string `yaml:"path"`
}

// schemaVersion is the user_version of schema. Open migrates a database
// at version 1, the first public one, and refuses any other.
const schemaVersion = 2

// schema is the store's schema at schemaVersion. An agent is one
// registration of a name, so a name has any number of ended agents and at
// most one live one, which the partial index enforces.
const schema = `CREATE TABLE agents (
	seq                INTEGER PRIMARY KEY,
	fqdn               TEXT NOT NULL,
	zone               TEXT NOT NULL,
	created_at         INTEGER NOT NULL,
	state              TEXT NOT NULL,
	last_transition_at INTEGER NOT NULL,
	revocation_reason  TEXT NOT NULL,
	name               TEXT NOT NULL,
	capabilities_url   TEXT NOT NULL,
	operational_key    TEXT NOT NULL,
	stream_id          TEXT NOT NULL,
	chain_head         TEXT,
	UNIQUE (fqdn, stream_id)
);
CREATE UNIQUE INDEX agents_live ON agents (fqdn) WHERE ` + live + `;`

// live is true for an agent that is neither REVOKED nor RETIRED.
const live = `state NOT IN ('REVOKED', 'RETIRED')`

// current orders the agents at one name with the one GetAgent returns
// first: the live one, else the one stored last by seq, which a copy of
// the table keeps where a rowid would not.
const current = `ORDER BY ` + live + ` DESC, seq DESC`

// Store is a registry.Store on one SQLite database.
//
// The store uses a single connection, which gives Memory one database
// rather than one per connection and makes every transaction the single
// writer the container promises. A transaction holds the connection until
// it ends, so transactions run one after another and never overlap,
// which is the serialisation registry.Store asks of InTransaction; the
// cost is that a call on the Store from inside InTransaction, rather than
// on the tx it was handed, waits forever.
type Store struct {
	db     *sql.DB
	logger *slog.Logger
}

// Open opens the database at path, creating it and its schema when absent.
// The path Memory opens an in-memory database. It returns an error wrapping
// store.ErrMigrationFailed when the file's schema version is not 0, 1 or
// this server's, or when creating or migrating the schema fails.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	if err := checkSchema(context.Background(), db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: schema of %s: %w", path, err)
	}
	return &Store{db: db, logger: slog.Default()}, nil
}

// ApplyLogger sets the store's logger, slog.Default until it is called.
// Call it before the store is used.
func (s *Store) ApplyLogger(logger *slog.Logger) { s.logger = logger }

// Close releases the database. A Memory store loses everything.
func (s *Store) Close() error {
	return s.db.Close()
}

// migrateV1 brings a version 1 database, which had no seq, to version 2.
// Each row's rowid becomes its seq, so the order it was stored in stays.
const migrateV1 = `ALTER TABLE agents RENAME TO agents_v1;
DROP INDEX agents_live;
` + schema + `
INSERT INTO agents (seq, ` + agentColumns + `) SELECT rowid, ` + agentColumns + ` FROM agents_v1;
DROP TABLE agents_v1;`

// checkSchema creates the schema on a new database, migrates one at
// version 1, and refuses any other version but schemaVersion.
func checkSchema(ctx context.Context, db *sql.DB) error {
	var version int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	var script string
	switch version {
	case schemaVersion:
		return nil
	case 0:
		script = schema
	case 1:
		script = migrateV1
	default:
		return fmt.Errorf("%w: schema version %d, this server's is %d and it migrates only from 1", store.ErrMigrationFailed, version, schemaVersion)
	}
	if err := applySchema(ctx, db, script); err != nil {
		return fmt.Errorf("%w: from version %d: %w", store.ErrMigrationFailed, version, err)
	}
	return nil
}

// applySchema runs script and sets the version to schemaVersion in one
// transaction.
func applySchema(ctx context.Context, db *sql.DB, script string) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	for _, q := range []string{script, fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion)} {
		if _, err = tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CreateAgent implements registry.Store.
func (s *Store) CreateAgent(ctx context.Context, a *registry.Agent) error {
	return agents{s.db}.create(ctx, a)
}

// GetAgent implements registry.Store.
func (s *Store) GetAgent(ctx context.Context, fqdn string) (*registry.Agent, error) {
	return agents{s.db}.get(ctx, fqdn)
}

// UpdateAgent implements registry.Store.
func (s *Store) UpdateAgent(ctx context.Context, a *registry.Agent) error {
	return agents{s.db}.update(ctx, a)
}

// DeleteAgent implements registry.Store.
func (s *Store) DeleteAgent(ctx context.Context, fqdn, streamID string) error {
	return agents{s.db}.delete(ctx, fqdn, streamID)
}

// ListAgents implements registry.Store.
func (s *Store) ListAgents(ctx context.Context, q registry.ListQuery) ([]*registry.Agent, error) {
	return agents{s.db}.list(ctx, q)
}

// InTransaction implements registry.Store. The transaction rolls back when
// fn returns an error or panics, and when ctx ends before the commit.
func (s *Store) InTransaction(ctx context.Context, fn func(tx registry.Store) error) (err error) {
	sqlTx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = sqlTx.Rollback()
		}
	}()
	if err := fn(&tx{agents{sqlTx}}); err != nil {
		return err
	}
	// database/sql rolls the transaction back on its own once ctx ends;
	// report that as the context's error rather than as a failed commit.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := sqlTx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit: %w", err)
	}
	committed = true
	return nil
}

// tx is the registry.Store that fn sees inside InTransaction.
type tx struct {
	agents
}

func (t *tx) CreateAgent(ctx context.Context, a *registry.Agent) error {
	return t.create(ctx, a)
}

func (t *tx) GetAgent(ctx context.Context, fqdn string) (*registry.Agent, error) {
	return t.get(ctx, fqdn)
}

func (t *tx) UpdateAgent(ctx context.Context, a *registry.Agent) error {
	return t.update(ctx, a)
}

func (t *tx) DeleteAgent(ctx context.Context, fqdn, streamID string) error {
	return t.delete(ctx, fqdn, streamID)
}

func (t *tx) ListAgents(ctx context.Context, q registry.ListQuery) ([]*registry.Agent, error) {
	return t.list(ctx, q)
}

// InTransaction joins the enclosing transaction.
func (t *tx) InTransaction(ctx context.Context, fn func(tx registry.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(t)
}

// querier is what *sql.DB and *sql.Tx have in common.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// agents is the agents table over a database or a transaction. Times are
// stored as Unix nanoseconds, so they sort.
type agents struct {
	q querier
}

const agentColumns = `fqdn, zone, created_at, state, last_transition_at, revocation_reason, name, capabilities_url, operational_key, stream_id, chain_head`

func (t agents) create(ctx context.Context, a *registry.Agent) error {
	head, err := jsonText(a.Head, "chain head")
	if err != nil {
		return err
	}
	res, err := t.q.ExecContext(ctx,
		`INSERT OR IGNORE INTO agents (`+agentColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.FQDN, a.Zone, a.CreatedAt.UnixNano(), string(a.State), a.LastTransitionAt.UnixNano(), a.RevocationReason, a.DisplayName, a.CapabilitiesURL, keyText(a.OperationalKey), a.StreamID, head)
	if err != nil {
		return fmt.Errorf("sqlite: create agent: %w", err)
	}
	return oneRow(res, registry.ErrAgentExists)
}

func (t agents) get(ctx context.Context, fqdn string) (*registry.Agent, error) {
	row := t.q.QueryRowContext(ctx, `SELECT `+agentColumns+` FROM agents WHERE fqdn = ? `+current+` LIMIT 1`, fqdn)
	a, err := scanAgent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, registry.ErrAgentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: get agent: %w", err)
	}
	return a, nil
}

func (t agents) update(ctx context.Context, a *registry.Agent) error {
	head, err := jsonText(a.Head, "chain head")
	if err != nil {
		return err
	}
	res, err := t.q.ExecContext(ctx,
		`UPDATE agents SET zone = ?, state = ?, last_transition_at = ?, revocation_reason = ?, name = ?, capabilities_url = ?, operational_key = ?, chain_head = ? WHERE fqdn = ? AND stream_id = ?`,
		a.Zone, string(a.State), a.LastTransitionAt.UnixNano(), a.RevocationReason, a.DisplayName, a.CapabilitiesURL, keyText(a.OperationalKey), head, a.FQDN, a.StreamID)
	if err != nil {
		return fmt.Errorf("sqlite: update agent: %w", err)
	}
	return oneRow(res, registry.ErrAgentNotFound)
}

func (t agents) delete(ctx context.Context, fqdn, streamID string) error {
	res, err := t.q.ExecContext(ctx, `DELETE FROM agents WHERE fqdn = ? AND stream_id = ?`, fqdn, streamID)
	if err != nil {
		return fmt.Errorf("sqlite: delete agent: %w", err)
	}
	return oneRow(res, registry.ErrAgentNotFound)
}

// list answers q with one statement: its filters, a keyset comparison on
// the sort key, FQDN and stream ID, and a negative LIMIT for no cap.
func (t agents) list(ctx context.Context, q registry.ListQuery) (_ []*registry.Agent, err error) {
	where, args := listWhere(q)
	keys := []string{"fqdn", "stream_id"}
	switch q.Sort {
	case registry.ListByCreatedAt:
		keys = append([]string{"created_at"}, keys...)
	case registry.ListByLastTransitionAt:
		keys = append([]string{"last_transition_at"}, keys...)
	}
	dir, cmp, from := "", ">", ">="
	if q.Descending {
		dir, cmp, from = " DESC", "<", "<="
	}
	if q.From != "" && q.Sort == registry.ListByFQDN {
		where = append(where, "fqdn "+from+" ?")
		args = append(args, q.From)
	}
	if p := q.After; p != nil {
		marks := "?, ?"
		if len(keys) == 3 {
			marks = "?, ?, ?"
			args = append(args, p.At.UnixNano())
		}
		where = append(where, "("+strings.Join(keys, ", ")+") "+cmp+" ("+marks+")")
		args = append(args, p.FQDN, p.StreamID)
	}
	limit := q.Limit
	if limit <= 0 {
		limit = -1
	}
	query := `SELECT ` + agentColumns + ` FROM agents`
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	query += ` ORDER BY ` + strings.Join(keys, dir+", ") + dir + ` LIMIT ?`
	rows, err := t.q.QueryContext(ctx, query, append(args, limit)...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list agents: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); err == nil && cerr != nil {
			err = fmt.Errorf("sqlite: list agents: %w", cerr)
		}
	}()
	var out []*registry.Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: list agents: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list agents: %w", err)
	}
	return out, nil
}

// listWhere is q's filters as SQL conditions and their arguments.
func listWhere(q registry.ListQuery) ([]string, []any) {
	var where []string
	var args []any
	if len(q.States) > 0 {
		where = append(where, "state IN (?"+strings.Repeat(", ?", len(q.States)-1)+")")
		for _, s := range q.States {
			args = append(args, string(s))
		}
	}
	for _, bound := range []struct {
		at   time.Time
		cond string
	}{
		{q.CreatedSince, "created_at >= ?"},
		{q.CreatedBefore, "created_at < ?"},
		{q.TransitionedSince, "last_transition_at >= ?"},
		{q.TransitionedBefore, "last_transition_at < ?"},
	} {
		if !bound.at.IsZero() {
			where = append(where, bound.cond)
			args = append(args, bound.at.UnixNano())
		}
	}
	if q.Zone != "" {
		where = append(where, "zone = ?")
		args = append(args, q.Zone)
	}
	if q.RevocationReason != "" {
		where = append(where, "revocation_reason = ?")
		args = append(args, q.RevocationReason)
	}
	return where, args
}

// oneRow returns missing when res touched no row: an INSERT OR IGNORE that
// hit an existing key, or an UPDATE or DELETE that matched nothing.
func oneRow(res sql.Result, missing error) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite: rows affected: %w", err)
	}
	if n == 0 {
		return missing
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanAgent(s scanner) (*registry.Agent, error) {
	var (
		a       registry.Agent
		created int64
		state   string
		at      int64
		key     string
		head    sql.NullString
	)
	if err := s.Scan(&a.FQDN, &a.Zone, &created, &state, &at, &a.RevocationReason, &a.DisplayName, &a.CapabilitiesURL, &key, &a.StreamID, &head); err != nil {
		return nil, err
	}
	a.State = dnsidlog.AgentState(state)
	a.CreatedAt, a.LastTransitionAt = time.Unix(0, created).UTC(), time.Unix(0, at).UTC()
	if key != "" {
		if err := a.OperationalKey.UnmarshalJSON([]byte(key)); err != nil {
			return nil, fmt.Errorf("agent %s: operational_key: %w", a.FQDN, err)
		}
	}
	if head.Valid {
		a.Head = new(registry.ChainHead)
		if err := json.Unmarshal([]byte(head.String), a.Head); err != nil {
			return nil, fmt.Errorf("agent %s: chain_head: %w", a.FQDN, err)
		}
	}
	return &a, nil
}

// jsonText is a JSON column: the value as JSON, or NULL for nil.
func jsonText[T any](v *T, what string) (any, error) {
	if v == nil {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("sqlite: encoding the %s: %w", what, err)
	}
	return string(b), nil
}

// keyText is the operational_key column: the JWK, or "" for no key.
func keyText(k registry.OperationalKey) string {
	if k.IsZero() {
		return ""
	}
	b, _ := k.MarshalJSON() // never fails for a non-zero key
	return string(b)
}
