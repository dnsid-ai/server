// Package sqlite is the registry's Store on SQLite, through a pure-Go
// driver so the static binary stays static. It is the only store: a
// persistent deployment opens a file under the data directory and the
// local profile opens Memory, so the two differ by path and nothing else.
package sqlite

import (
	"context"
	"database/sql"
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
}

// Store is a registry.Store on one SQLite database.
//
// The store uses a single connection, which gives Memory one database
// rather than one per connection and makes every transaction the single
// writer the container promises. A transaction therefore holds the
// connection until it ends, and a call on the Store from inside
// InTransaction, rather than on the tx it was handed, waits forever.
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
func (s *Store) ListAgents(ctx context.Context) ([]*registry.Agent, error) {
	return agents{s.db}.list(ctx)
}

// CreateChallenge implements registry.Store.
func (s *Store) CreateChallenge(ctx context.Context, c *registry.Challenge) error {
	return challenges{s.db}.create(ctx, c)
}

// GetChallenge implements registry.Store.
func (s *Store) GetChallenge(ctx context.Context, fqdn string) (*registry.Challenge, error) {
	return challenges{s.db}.get(ctx, fqdn)
}

// ConsumeChallenge implements registry.Store. One DELETE keyed by both
// the agent and the nonce is what makes a nonce answerable once: the
// database removes the row for exactly one caller.
func (s *Store) ConsumeChallenge(ctx context.Context, fqdn, nonce string) error {
	return challenges{s.db}.consume(ctx, fqdn, nonce)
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
	if err := fn(&tx{agents{sqlTx}, challenges{sqlTx}}); err != nil {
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
	challenges
}

func (t *tx) CreateAgent(ctx context.Context, a *registry.Agent) error {
	return t.agents.create(ctx, a)
}

func (t *tx) GetAgent(ctx context.Context, fqdn string) (*registry.Agent, error) {
	return t.agents.get(ctx, fqdn)
}

func (t *tx) UpdateAgent(ctx context.Context, a *registry.Agent) error {
	return t.update(ctx, a)
}

func (t *tx) ListAgents(ctx context.Context) ([]*registry.Agent, error) {
	return t.list(ctx)
}

func (t *tx) CreateChallenge(ctx context.Context, c *registry.Challenge) error {
	return t.challenges.create(ctx, c)
}

func (t *tx) GetChallenge(ctx context.Context, fqdn string) (*registry.Challenge, error) {
	return t.challenges.get(ctx, fqdn)
}

func (t *tx) ConsumeChallenge(ctx context.Context, fqdn, nonce string) error {
	return t.consume(ctx, fqdn, nonce)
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

const agentColumns = `fqdn, created_at, state, last_transition_at, revocation_reason, name, capabilities_url, operational_key`

func (t agents) create(ctx context.Context, a *registry.Agent) error {
	res, err := t.q.ExecContext(ctx,
		`INSERT OR IGNORE INTO agents (`+agentColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		a.FQDN, formatTime(a.CreatedAt), string(a.State), formatTime(a.LastTransitionAt), a.RevocationReason, a.Name, a.CapabilitiesURL, keyText(a.OperationalKey))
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
	res, err := t.q.ExecContext(ctx,
		`UPDATE agents SET created_at = ?, state = ?, last_transition_at = ?, revocation_reason = ?, name = ?, capabilities_url = ?, operational_key = ? WHERE fqdn = ?`,
		formatTime(a.CreatedAt), string(a.State), formatTime(a.LastTransitionAt), a.RevocationReason, a.Name, a.CapabilitiesURL, keyText(a.OperationalKey), a.FQDN)
	if err != nil {
		return fmt.Errorf("sqlite: update agent: %w", err)
	}
	return oneRow(res, registry.ErrAgentNotFound)
}

func (t agents) list(ctx context.Context) (_ []*registry.Agent, err error) {
	rows, err := t.q.QueryContext(ctx, `SELECT `+agentColumns+` FROM agents ORDER BY fqdn`)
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
		a       registry.Agent
		created string
		state   string
		at      string
		key     string
	)
	if err := s.Scan(&a.FQDN, &created, &state, &at, &a.RevocationReason, &a.Name, &a.CapabilitiesURL, &key); err != nil {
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
	return &a, nil
}

// keyText is the operational_key column: the JWK, or "" for no key.
func keyText(k registry.OperationalKey) string {
	if k.IsZero() {
		return ""
	}
	b, _ := k.MarshalJSON() // never fails for a non-zero key
	return string(b)
}

// challenges is the challenges table over a database or a transaction.
type challenges struct {
	q querier
}

func (t challenges) create(ctx context.Context, c *registry.Challenge) error {
	res, err := t.q.ExecContext(ctx,
		`INSERT OR IGNORE INTO challenges (fqdn, nonce, expires_at) VALUES (?, ?, ?)`,
		c.FQDN, c.Nonce, formatTime(c.ExpiresAt))
	if err != nil {
		return fmt.Errorf("sqlite: create challenge: %w", err)
	}
	return oneRow(res, registry.ErrChallengeExists)
}

func (t challenges) get(ctx context.Context, fqdn string) (*registry.Challenge, error) {
	var (
		c  registry.Challenge
		at string
	)
	err := t.q.QueryRowContext(ctx, `SELECT fqdn, nonce, expires_at FROM challenges WHERE fqdn = ?`, fqdn).Scan(&c.FQDN, &c.Nonce, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, registry.ErrChallengeNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: get challenge: %w", err)
	}
	if c.ExpiresAt, err = parseTime(at); err != nil {
		return nil, fmt.Errorf("sqlite: get challenge: %s: expires_at: %w", fqdn, err)
	}
	return &c, nil
}

func (t challenges) consume(ctx context.Context, fqdn, nonce string) error {
	res, err := t.q.ExecContext(ctx, `DELETE FROM challenges WHERE fqdn = ? AND nonce = ?`, fqdn, nonce)
	if err != nil {
		return fmt.Errorf("sqlite: consume challenge: %w", err)
	}
	return oneRow(res, registry.ErrChallengeNotFound)
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, s)
}
