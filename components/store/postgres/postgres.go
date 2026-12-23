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

// Package postgres is the registry's Store on a Postgres database, through
// pgx's database/sql driver, which is pure Go, so the static binary stays
// static.
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver

	"github.com/dnsid-ai/server/components/store"
	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/registry"
)

// Config is the postgres block of the configuration file (ADR 0003). The
// composition root decodes the block into it and passes Connection's value
// to Open.
type Config struct {
	// Connection is the required database to open, as a libpq connection
	// string or URL, which may carry the password. No error repeats it.
	Connection config.Secret `yaml:"connection"`
}

// schemaVersion is the version createSchema records in the metastate table.
const schemaVersion = 1

// schema is the store's schema at schemaVersion. A name has any number of
// ended agents and at most one live one, which the partial index enforces.
const schema = `CREATE TABLE agents (
	seq                BIGINT GENERATED ALWAYS AS IDENTITY,
	fqdn               TEXT COLLATE "C" NOT NULL,
	zone               TEXT NOT NULL,
	created_at         TIMESTAMPTZ NOT NULL,
	state              TEXT NOT NULL,
	last_transition_at TIMESTAMPTZ NOT NULL,
	revocation_reason  TEXT NOT NULL,
	name               TEXT NOT NULL,
	capabilities_url   TEXT NOT NULL,
	operational_key    TEXT NOT NULL,
	stream_id          TEXT COLLATE "C" NOT NULL,
	chain_head         TEXT,
	PRIMARY KEY (fqdn, stream_id)
);
CREATE UNIQUE INDEX agents_live ON agents (fqdn) WHERE ` + live + `;
CREATE TABLE metastate (
	k TEXT PRIMARY KEY,
	v JSONB NOT NULL
);`

// live is true for an agent that is neither REVOKED nor RETIRED.
const live = `state NOT IN ('REVOKED', 'RETIRED')`

// current orders the agents at one name with the one GetAgent returns
// first: the live one, else the one stored last by seq.
const current = `ORDER BY ` + live + ` DESC, seq DESC`

// Store is a registry.Store on one Postgres database.
//
// A transaction's GetAgent locks the row it returns with FOR UPDATE, so a
// second transaction reading the same agent waits for the first to end
// and then reads what it wrote, which is the serialisation registry.Store
// asks of InTransaction.
type Store struct {
	db     *sql.DB
	logger *slog.Logger
}

// Open connects to the database connection names and creates the schema
// when the database has none. It returns an error wrapping
// store.ErrMigrationFailed when the schema is at another version or
// cannot be created. No error repeats the password.
func Open(ctx context.Context, connection string) (*Store, error) {
	if connection == "" {
		return nil, errors.New("postgres: connection is required")
	}
	db, err := sql.Open("pgx", connection)
	if err != nil {
		return nil, fmt.Errorf("postgres: open: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("postgres: connect: %w", err)
	}
	if err := checkSchema(ctx, db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("postgres: schema: %w", err)
	}
	return &Store{db: db, logger: slog.Default()}, nil
}

// ApplyLogger sets the store's logger, slog.Default until it is called.
// Call it before the store is used.
func (s *Store) ApplyLogger(logger *slog.Logger) { s.logger = logger }

// Close releases the store's connections.
func (s *Store) Close() error {
	return s.db.Close()
}

// checkSchema creates the schema on a database without one and refuses
// any version but schemaVersion.
func checkSchema(ctx context.Context, db *sql.DB) error {
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('metastate') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if err := createSchema(ctx, db); err != nil {
			return fmt.Errorf("%w: creating it: %w", store.ErrMigrationFailed, err)
		}
		return nil
	}
	var version int
	err := db.QueryRowContext(ctx, `SELECT (v->>'version')::int FROM metastate WHERE k = 'schema'`).Scan(&version)
	if err != nil {
		return fmt.Errorf("%w: reading its version: %w", store.ErrMigrationFailed, err)
	}
	if version != schemaVersion {
		return fmt.Errorf("%w: schema version %d, this server's is %d", store.ErrMigrationFailed, version, schemaVersion)
	}
	return nil
}

// createSchema runs schema and records schemaVersion in one transaction.
func createSchema(ctx context.Context, db *sql.DB) (err error) {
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
	if _, err = tx.ExecContext(ctx, `INSERT INTO metastate (k, v) VALUES ('schema', jsonb_build_object('version', $1::int))`, schemaVersion); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateAgent implements registry.Store.
func (s *Store) CreateAgent(ctx context.Context, a *registry.Agent) error {
	return agents{s.db, noLock}.create(ctx, a)
}

// GetAgent implements registry.Store.
func (s *Store) GetAgent(ctx context.Context, fqdn string) (*registry.Agent, error) {
	return agents{s.db, noLock}.get(ctx, fqdn)
}

// UpdateAgent implements registry.Store.
func (s *Store) UpdateAgent(ctx context.Context, a *registry.Agent) error {
	return agents{s.db, noLock}.update(ctx, a)
}

// DeleteAgent implements registry.Store.
func (s *Store) DeleteAgent(ctx context.Context, fqdn, streamID string) error {
	return agents{s.db, noLock}.delete(ctx, fqdn, streamID)
}

// ListAgents implements registry.Store.
func (s *Store) ListAgents(ctx context.Context, q registry.ListQuery) ([]*registry.Agent, error) {
	return agents{s.db, noLock}.list(ctx, q)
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
	if err := fn(&tx{agents{sqlTx, lockRow}}); err != nil {
		return err
	}
	// database/sql rolls the transaction back on its own once ctx ends;
	// report that as the context's error rather than as a failed commit.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := sqlTx.Commit(); err != nil {
		return fmt.Errorf("postgres: commit: %w", err)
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

// lockRow ends get's query inside a transaction, so the row it reads
// stays the transaction's until it ends.
const lockRow = ` FOR UPDATE`

// noLock ends get's query outside a transaction.
const noLock = ``

// agents is the agents table over the database or a transaction, whose
// get ends in lock.
type agents struct {
	q    querier
	lock string
}

const agentColumns = `fqdn, zone, created_at, state, last_transition_at, revocation_reason, name, capabilities_url, operational_key, stream_id, chain_head`

func (t agents) create(ctx context.Context, a *registry.Agent) error {
	head, err := jsonText(a.Head, "chain head")
	if err != nil {
		return err
	}
	res, err := t.q.ExecContext(ctx,
		`INSERT INTO agents (`+agentColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT DO NOTHING`,
		a.FQDN, a.Zone, a.CreatedAt, string(a.State), a.LastTransitionAt, a.RevocationReason, a.DisplayName, a.CapabilitiesURL, keyText(a.OperationalKey), a.StreamID, head)
	if err != nil {
		return fmt.Errorf("postgres: create agent: %w", err)
	}
	return oneRow(res, registry.ErrAgentExists)
}

func (t agents) get(ctx context.Context, fqdn string) (*registry.Agent, error) {
	row := t.q.QueryRowContext(ctx, `SELECT `+agentColumns+` FROM agents WHERE fqdn = $1 `+current+` LIMIT 1`+t.lock, fqdn)
	a, err := scanAgent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, registry.ErrAgentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: get agent: %w", err)
	}
	return a, nil
}

func (t agents) update(ctx context.Context, a *registry.Agent) error {
	head, err := jsonText(a.Head, "chain head")
	if err != nil {
		return err
	}
	res, err := t.q.ExecContext(ctx,
		`UPDATE agents SET zone = $1, state = $2, last_transition_at = $3, revocation_reason = $4, name = $5, capabilities_url = $6, operational_key = $7, chain_head = $8 WHERE fqdn = $9 AND stream_id = $10`,
		a.Zone, string(a.State), a.LastTransitionAt, a.RevocationReason, a.DisplayName, a.CapabilitiesURL, keyText(a.OperationalKey), head, a.FQDN, a.StreamID)
	if err != nil {
		return fmt.Errorf("postgres: update agent: %w", err)
	}
	return oneRow(res, registry.ErrAgentNotFound)
}

func (t agents) delete(ctx context.Context, fqdn, streamID string) error {
	res, err := t.q.ExecContext(ctx, `DELETE FROM agents WHERE fqdn = $1 AND stream_id = $2`, fqdn, streamID)
	if err != nil {
		return fmt.Errorf("postgres: delete agent: %w", err)
	}
	return oneRow(res, registry.ErrAgentNotFound)
}

// params collects a statement's arguments and names each one's placeholder.
type params []any

func (p *params) add(v any) string {
	*p = append(*p, v)
	return "$" + strconv.Itoa(len(*p))
}

// list answers q with one statement: its filters, a keyset comparison on
// the sort key, FQDN and stream ID, and a LIMIT only when q has one.
func (t agents) list(ctx context.Context, q registry.ListQuery) (_ []*registry.Agent, err error) {
	var args params
	where := listWhere(q, &args)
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
		where = append(where, "fqdn "+from+" "+args.add(q.From))
	}
	if p := q.After; p != nil {
		var marks []string
		if len(keys) == 3 {
			marks = append(marks, args.add(p.At))
		}
		marks = append(marks, args.add(p.FQDN), args.add(p.StreamID))
		where = append(where, "("+strings.Join(keys, ", ")+") "+cmp+" ("+strings.Join(marks, ", ")+")")
	}
	query := `SELECT ` + agentColumns + ` FROM agents`
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	query += ` ORDER BY ` + strings.Join(keys, dir+", ") + dir
	if q.Limit > 0 {
		query += ` LIMIT ` + args.add(q.Limit)
	}
	rows, err := t.q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres: list agents: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); err == nil && cerr != nil {
			err = fmt.Errorf("postgres: list agents: %w", cerr)
		}
	}()
	var out []*registry.Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, fmt.Errorf("postgres: list agents: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: list agents: %w", err)
	}
	return out, nil
}

// listWhere is q's filters as SQL conditions, their arguments added to args.
func listWhere(q registry.ListQuery, args *params) []string {
	var where []string
	if len(q.States) > 0 {
		marks := make([]string, len(q.States))
		for i, s := range q.States {
			marks[i] = args.add(string(s))
		}
		where = append(where, "state IN ("+strings.Join(marks, ", ")+")")
	}
	for _, bound := range []struct {
		at  time.Time
		col string
		op  string
	}{
		{q.CreatedSince, "created_at", ">="},
		{q.CreatedBefore, "created_at", "<"},
		{q.TransitionedSince, "last_transition_at", ">="},
		{q.TransitionedBefore, "last_transition_at", "<"},
	} {
		if !bound.at.IsZero() {
			where = append(where, bound.col+" "+bound.op+" "+args.add(bound.at))
		}
	}
	if q.Zone != "" {
		where = append(where, "zone = "+args.add(q.Zone))
	}
	if q.RevocationReason != "" {
		where = append(where, "revocation_reason = "+args.add(q.RevocationReason))
	}
	return where
}

// oneRow returns missing when res touched no row: an INSERT that hit an
// existing key, or an UPDATE or DELETE that matched nothing.
func oneRow(res sql.Result, missing error) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: rows affected: %w", err)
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
		a     registry.Agent
		state string
		key   string
		head  sql.NullString
	)
	if err := s.Scan(&a.FQDN, &a.Zone, &a.CreatedAt, &state, &a.LastTransitionAt, &a.RevocationReason, &a.DisplayName, &a.CapabilitiesURL, &key, &a.StreamID, &head); err != nil {
		return nil, err
	}
	a.State = dnsidlog.AgentState(state)
	a.CreatedAt, a.LastTransitionAt = a.CreatedAt.UTC(), a.LastTransitionAt.UTC()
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
		return nil, fmt.Errorf("postgres: encoding the %s: %w", what, err)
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
