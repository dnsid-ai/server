// Package sqlite is the registry's Store on SQLite, through a pure-Go
// driver so the static binary stays static. It is the only store: a
// persistent deployment opens a file under the data directory and the
// local profile opens Memory, so the two differ by path and nothing else.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	_ "modernc.org/sqlite" // registers the "sqlite" driver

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

// migrations is the schema as a sequence of steps. Open applies the steps
// past the database's user_version, so a step is appended, never edited.
// A step can hold several statements; the driver runs them in order.
var migrations = []string{
	`CREATE TABLE agents (
		fqdn               TEXT PRIMARY KEY NOT NULL,
		state              TEXT NOT NULL,
		last_transition_at TEXT NOT NULL,
		revocation_reason  TEXT NOT NULL DEFAULT ''
	)`,
	// Step 2.2: what registration records about an agent, and its
	// outstanding challenge. The operational key is the JWK's JSON.
	`ALTER TABLE agents ADD COLUMN name TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN capabilities_url TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN operational_key TEXT NOT NULL DEFAULT '';
	CREATE TABLE challenges (
		fqdn       TEXT PRIMARY KEY NOT NULL,
		nonce      TEXT NOT NULL,
		expires_at TEXT NOT NULL
	)`,
	// Step 2.3: when the agent was registered. An agent from before this
	// step takes its last transition time, the nearest thing recorded.
	`ALTER TABLE agents ADD COLUMN created_at TEXT NOT NULL DEFAULT '';
	UPDATE agents SET created_at = last_transition_at WHERE created_at = ''`,
	// Step 2.4: the challenge is a field of the agent, NULL when it has
	// none. The open challenges move across and their table goes.
	`ALTER TABLE agents ADD COLUMN challenge_nonce TEXT;
	ALTER TABLE agents ADD COLUMN challenge_expires_at TEXT;
	UPDATE agents SET
		challenge_nonce = (SELECT nonce FROM challenges WHERE challenges.fqdn = agents.fqdn),
		challenge_expires_at = (SELECT expires_at FROM challenges WHERE challenges.fqdn = agents.fqdn)
	WHERE fqdn IN (SELECT fqdn FROM challenges);
	DROP TABLE challenges`,
	// The challenge columns go: nothing reads them. An agent in
	// PROVISIONING stays there for the ISSUANCE entry to activate.
	`ALTER TABLE agents DROP COLUMN challenge_nonce;
	ALTER TABLE agents DROP COLUMN challenge_expires_at`,
	// Step 3.3: the zone the agent was registered under. The store cannot
	// backfill it, so an agent from before this step keeps ''.
	`ALTER TABLE agents ADD COLUMN zone TEXT NOT NULL DEFAULT ''`,
	// Step 5.3: the agent's lifecycle stream, which the registry assigns
	// to an agent from before on its next move.
	`ALTER TABLE agents ADD COLUMN stream_id TEXT NOT NULL DEFAULT ''`,
	// The agent's ISSUANCE preparation as one JSON value, NULL when it
	// has none.
	`ALTER TABLE agents ADD COLUMN issuance TEXT`,
	// Step 5.5: the last entry of the agent's stream the registry
	// finished, as one JSON value, NULL until its ISSUANCE is in the log.
	`ALTER TABLE agents ADD COLUMN chain_head TEXT`,
}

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
	db *sql.DB
}

// Open opens the database at path, creating it when absent, and brings its
// schema up to date. The path Memory opens an in-memory database.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	if err := migrate(context.Background(), db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: migrate %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

// Close releases the database. A Memory store loses everything.
func (s *Store) Close() error {
	return s.db.Close()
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

// ListAgents implements registry.Store.
func (s *Store) ListAgents(ctx context.Context, after string, limit int) ([]*registry.Agent, error) {
	return agents{s.db}.list(ctx, after, limit)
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

func (t *tx) ListAgents(ctx context.Context, after string, limit int) ([]*registry.Agent, error) {
	return t.list(ctx, after, limit)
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
// stored as RFC 3339 text in UTC with nanoseconds.
type agents struct {
	q querier
}

const agentColumns = `fqdn, zone, created_at, state, last_transition_at, revocation_reason, name, capabilities_url, operational_key, stream_id, issuance, chain_head`

func (t agents) create(ctx context.Context, a *registry.Agent) error {
	issuance, err := jsonText(a.Issuance, "issuance")
	if err != nil {
		return err
	}
	head, err := jsonText(a.Head, "chain head")
	if err != nil {
		return err
	}
	res, err := t.q.ExecContext(ctx,
		`INSERT OR IGNORE INTO agents (`+agentColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.FQDN, a.Zone, formatTime(a.CreatedAt), string(a.State), formatTime(a.LastTransitionAt), a.RevocationReason, a.Name, a.CapabilitiesURL, keyText(a.OperationalKey), a.StreamID, issuance, head)
	if err != nil {
		return fmt.Errorf("sqlite: create agent: %w", err)
	}
	return oneRow(res, registry.ErrAgentExists)
}

func (t agents) get(ctx context.Context, fqdn string) (*registry.Agent, error) {
	row := t.q.QueryRowContext(ctx, `SELECT `+agentColumns+` FROM agents WHERE fqdn = ?`, fqdn)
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
	issuance, err := jsonText(a.Issuance, "issuance")
	if err != nil {
		return err
	}
	head, err := jsonText(a.Head, "chain head")
	if err != nil {
		return err
	}
	res, err := t.q.ExecContext(ctx,
		`UPDATE agents SET zone = ?, state = ?, last_transition_at = ?, revocation_reason = ?, name = ?, capabilities_url = ?, operational_key = ?, stream_id = ?, issuance = ?, chain_head = ? WHERE fqdn = ?`,
		a.Zone, string(a.State), formatTime(a.LastTransitionAt), a.RevocationReason, a.Name, a.CapabilitiesURL, keyText(a.OperationalKey), a.StreamID, issuance, head, a.FQDN)
	if err != nil {
		return fmt.Errorf("sqlite: update agent: %w", err)
	}
	return oneRow(res, registry.ErrAgentNotFound)
}

// list pages through the table in fqdn order; a negative LIMIT is
// SQLite's spelling of no limit.
func (t agents) list(ctx context.Context, after string, limit int) (_ []*registry.Agent, err error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := t.q.QueryContext(ctx, `SELECT `+agentColumns+` FROM agents WHERE fqdn > ? ORDER BY fqdn LIMIT ?`, after, limit)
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

// oneRow returns missing when res touched no row: an INSERT OR IGNORE that
// hit an existing key, or an UPDATE that matched nothing.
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
		a        registry.Agent
		created  string
		state    string
		at       string
		key      string
		issuance sql.NullString
		head     sql.NullString
	)
	if err := s.Scan(&a.FQDN, &a.Zone, &created, &state, &at, &a.RevocationReason, &a.Name, &a.CapabilitiesURL, &key, &a.StreamID, &issuance, &head); err != nil {
		return nil, err
	}
	a.State = dnsidlog.AgentState(state)
	var err error
	if a.CreatedAt, err = parseTime(created); err != nil {
		return nil, fmt.Errorf("agent %s: created_at: %w", a.FQDN, err)
	}
	if a.LastTransitionAt, err = parseTime(at); err != nil {
		return nil, fmt.Errorf("agent %s: last_transition_at: %w", a.FQDN, err)
	}
	if key != "" {
		if err := a.OperationalKey.UnmarshalJSON([]byte(key)); err != nil {
			return nil, fmt.Errorf("agent %s: operational_key: %w", a.FQDN, err)
		}
	}
	if issuance.Valid {
		a.Issuance = new(registry.Issuance)
		if err := json.Unmarshal([]byte(issuance.String), a.Issuance); err != nil {
			return nil, fmt.Errorf("agent %s: issuance: %w", a.FQDN, err)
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

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, s)
}
