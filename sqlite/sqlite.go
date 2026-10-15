// Package sqlite is the registry.Store on SQLite: one database file under
// the data directory, written by one connection, read and written through
// database/sql over the pure-Go modernc.org/sqlite driver so the server
// binary stays static.
//
// The package isolates the driver. Nothing in its exported API mentions a
// driver type, and the schema lives in embedded SQL migrations applied by
// Open, so the composition root only names a file.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/dnsid-ai/server/registry"
)

// busyTimeout is how long the connection waits for a lock held by another
// process on the same file before failing. The server is the single writer
// of its database, so this only matters when a second process, such as an
// operator's shell, holds the file.
const busyTimeout = 5 * time.Second

// Store is a registry.Store on one SQLite database file. Open returns one;
// it is safe for concurrent use and must be closed with Close.
type Store struct {
	db      *sql.DB
	version int
}

var _ registry.Store = (*Store)(nil)

// Open opens, or creates, the database at path and brings its schema up to
// date. The parent directory is created when missing. The file is in WAL
// mode, so SQLite keeps "-wal" and "-shm" files beside it while the store
// is open.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, fmt.Errorf("sqlite: open %s: %w", path, err)
	}
	// One connection, so every statement and transaction is serialised in
	// the order the pool hands it out, and a transaction never waits on a
	// write lock held by another connection of this process.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: migrate %s: %w", path, err)
	}
	return s, nil
}

// dsn builds the driver's data source name: the path, then the pragmas
// applied to every connection and the transaction mode. _txlock=immediate
// makes database/sql's BeginTx issue BEGIN IMMEDIATE, so a transaction
// takes the write lock when it starts rather than at its first write.
func dsn(path string) string {
	return path +
		"?_txlock=immediate" +
		fmt.Sprintf("&_pragma=busy_timeout(%d)", busyTimeout.Milliseconds()) +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_pragma=foreign_keys(ON)"
}

// Close closes the database. The store must not be used afterwards.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("sqlite: close: %w", err)
	}
	return nil
}

// SchemaVersion returns the version of the newest migration applied to the
// database, which after Open is the newest migration this package knows.
func (s *Store) SchemaVersion() int { return s.version }

// CreateAgent implements registry.Store.
func (s *Store) CreateAgent(ctx context.Context, a *registry.Agent) error {
	return s.view().CreateAgent(ctx, a)
}

// Agent implements registry.Store.
func (s *Store) Agent(ctx context.Context, fqdn string) (*registry.Agent, error) {
	return s.view().Agent(ctx, fqdn)
}

// UpdateAgent implements registry.Store.
func (s *Store) UpdateAgent(ctx context.Context, a *registry.Agent) error {
	return s.view().UpdateAgent(ctx, a)
}

// ListAgents implements registry.Store.
func (s *Store) ListAgents(ctx context.Context, after string, limit int) ([]*registry.Agent, error) {
	return s.view().ListAgents(ctx, after, limit)
}

// PutChallenge implements registry.Store.
func (s *Store) PutChallenge(ctx context.Context, c *registry.Challenge) error {
	return s.view().PutChallenge(ctx, c)
}

// Challenge implements registry.Store.
func (s *Store) Challenge(ctx context.Context, fqdn string) (*registry.Challenge, error) {
	return s.view().Challenge(ctx, fqdn)
}

// DeleteChallenge implements registry.Store.
func (s *Store) DeleteChallenge(ctx context.Context, fqdn string) error {
	return s.view().DeleteChallenge(ctx, fqdn)
}

// CreateAPIKey implements registry.Store.
func (s *Store) CreateAPIKey(ctx context.Context, k *registry.APIKey) error {
	return s.view().CreateAPIKey(ctx, k)
}

// APIKeyByHash implements registry.Store.
func (s *Store) APIKeyByHash(ctx context.Context, hash []byte) (*registry.APIKey, error) {
	return s.view().APIKeyByHash(ctx, hash)
}

// ListAPIKeys implements registry.Store.
func (s *Store) ListAPIKeys(ctx context.Context) ([]*registry.APIKey, error) {
	return s.view().ListAPIKeys(ctx)
}

// DeleteAPIKey implements registry.Store.
func (s *Store) DeleteAPIKey(ctx context.Context, id string) error {
	return s.view().DeleteAPIKey(ctx, id)
}

// AppendEvent implements registry.Store.
func (s *Store) AppendEvent(ctx context.Context, e *registry.Event) error {
	return s.view().AppendEvent(ctx, e)
}

// Events implements registry.Store.
func (s *Store) Events(ctx context.Context, fqdn string, before int64, limit int) ([]*registry.Event, error) {
	return s.view().Events(ctx, fqdn, before, limit)
}

// InTransaction implements registry.Store. fn runs inside one BEGIN
// IMMEDIATE transaction, committed when fn returns nil and rolled back
// otherwise. Because the store has one connection, fn must not call the
// Store itself; that would wait for the connection the transaction holds.
func (s *Store) InTransaction(ctx context.Context, fn func(tx registry.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sqlTx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin: %w", err)
	}
	if err := fn(&tx{q: sqlTx}); err != nil {
		_ = sqlTx.Rollback()
		return err
	}
	if err := sqlTx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit: %w", err)
	}
	return nil
}

// view returns the Tx over the database itself, where each statement is
// its own implicit transaction.
func (s *Store) view() *tx { return &tx{q: s.db} }

// querier is what tx needs from the database: *sql.DB outside a
// transaction and *sql.Tx inside one.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// tx is the registry.Tx over a querier. It owns no state; the database
// holds everything, so every agent handed out is freshly scanned and every
// one taken in is copied into a row.
type tx struct {
	q querier
}

var _ registry.Tx = (*tx)(nil)

const agentColumns = "fqdn, state, operational_key, key_since, key_history, self_managed, revocation_reason, log_stream, log_seq, log_index, log_event_id, log_entry_hash, created_at, updated_at, last_transition_at"

func (tx *tx) CreateAgent(ctx context.Context, a *registry.Agent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	res, err := tx.q.ExecContext(ctx,
		`INSERT INTO agents (`+agentColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (fqdn) DO NOTHING`,
		a.FQDN, string(a.State), blob(a.OperationalKey.JWK), formatTime(a.OperationalKey.Since), keyHistory(a.KeyHistory), a.SelfManaged, string(a.RevocationReason), a.LogStream,
		a.LogHead.Seq, a.LogHead.Index, a.LogHead.EventID, a.LogHead.EntryHash,
		formatTime(a.CreatedAt), formatTime(a.UpdatedAt), formatTime(a.LastTransitionAt))
	if err != nil {
		return fmt.Errorf("sqlite: create agent %s: %w", a.FQDN, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("sqlite: create agent %s: %w", a.FQDN, err)
	} else if n == 0 {
		return fmt.Errorf("sqlite: agent %s: %w", a.FQDN, registry.ErrAlreadyExists)
	}
	return nil
}

func (tx *tx) Agent(ctx context.Context, fqdn string) (*registry.Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	row := tx.q.QueryRowContext(ctx, `SELECT `+agentColumns+` FROM agents WHERE fqdn = ?`, fqdn)
	a, err := scanAgent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("sqlite: agent %s: %w", fqdn, registry.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: agent %s: %w", fqdn, err)
	}
	return a, nil
}

func (tx *tx) UpdateAgent(ctx context.Context, a *registry.Agent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	res, err := tx.q.ExecContext(ctx,
		`UPDATE agents SET state = ?, operational_key = ?, key_since = ?, key_history = ?, self_managed = ?, revocation_reason = ?, log_stream = ?,
		 log_seq = ?, log_index = ?, log_event_id = ?, log_entry_hash = ?,
		 created_at = ?, updated_at = ?, last_transition_at = ? WHERE fqdn = ?`,
		string(a.State), blob(a.OperationalKey.JWK), formatTime(a.OperationalKey.Since), keyHistory(a.KeyHistory), a.SelfManaged, string(a.RevocationReason), a.LogStream,
		a.LogHead.Seq, a.LogHead.Index, a.LogHead.EventID, a.LogHead.EntryHash,
		formatTime(a.CreatedAt), formatTime(a.UpdatedAt), formatTime(a.LastTransitionAt), a.FQDN)
	if err != nil {
		return fmt.Errorf("sqlite: update agent %s: %w", a.FQDN, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("sqlite: update agent %s: %w", a.FQDN, err)
	} else if n == 0 {
		return fmt.Errorf("sqlite: agent %s: %w", a.FQDN, registry.ErrNotFound)
	}
	return nil
}

func (tx *tx) ListAgents(ctx context.Context, after string, limit int) ([]*registry.Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A negative LIMIT means no limit in SQLite.
	if limit <= 0 {
		limit = -1
	}
	rows, err := tx.q.QueryContext(ctx, `SELECT `+agentColumns+` FROM agents WHERE fqdn > ? ORDER BY fqdn LIMIT ?`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list agents: %w", err)
	}
	defer rows.Close()
	var list []*registry.Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: list agents: %w", err)
		}
		list = append(list, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list agents: %w", err)
	}
	return list, nil
}

const challengeColumns = "fqdn, nonce, issued_at, expires_at"

func (tx *tx) PutChallenge(ctx context.Context, c *registry.Challenge) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := tx.q.ExecContext(ctx,
		`INSERT INTO challenges (`+challengeColumns+`) VALUES (?, ?, ?, ?)
		 ON CONFLICT (fqdn) DO UPDATE SET nonce = excluded.nonce,
		 issued_at = excluded.issued_at, expires_at = excluded.expires_at`,
		c.FQDN, c.Nonce, formatTime(c.IssuedAt), formatTime(c.ExpiresAt))
	if err != nil {
		return fmt.Errorf("sqlite: put challenge for %s: %w", c.FQDN, err)
	}
	return nil
}

func (tx *tx) Challenge(ctx context.Context, fqdn string) (*registry.Challenge, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var (
		c               registry.Challenge
		issued, expires string
	)
	row := tx.q.QueryRowContext(ctx, `SELECT `+challengeColumns+` FROM challenges WHERE fqdn = ?`, fqdn)
	err := row.Scan(&c.FQDN, &c.Nonce, &issued, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("sqlite: challenge for %s: %w", fqdn, registry.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: challenge for %s: %w", fqdn, err)
	}
	if c.IssuedAt, err = parseTime(issued); err != nil {
		return nil, fmt.Errorf("sqlite: challenge for %s: issued_at: %w", fqdn, err)
	}
	if c.ExpiresAt, err = parseTime(expires); err != nil {
		return nil, fmt.Errorf("sqlite: challenge for %s: expires_at: %w", fqdn, err)
	}
	return &c, nil
}

func (tx *tx) DeleteChallenge(ctx context.Context, fqdn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	res, err := tx.q.ExecContext(ctx, `DELETE FROM challenges WHERE fqdn = ?`, fqdn)
	if err != nil {
		return fmt.Errorf("sqlite: delete challenge for %s: %w", fqdn, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("sqlite: delete challenge for %s: %w", fqdn, err)
	} else if n == 0 {
		return fmt.Errorf("sqlite: challenge for %s: %w", fqdn, registry.ErrNotFound)
	}
	return nil
}

const apiKeyColumns = "id, name, role, hash, created_at"

func (tx *tx) CreateAPIKey(ctx context.Context, k *registry.APIKey) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// ON CONFLICT with no target covers both unique constraints, the ID
	// and the hash, so either collision is ErrAlreadyExists.
	res, err := tx.q.ExecContext(ctx,
		`INSERT INTO api_keys (`+apiKeyColumns+`) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT DO NOTHING`,
		k.ID, k.Name, k.Role, blob(k.Hash), formatTime(k.CreatedAt))
	if err != nil {
		return fmt.Errorf("sqlite: create api key %s: %w", k.ID, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("sqlite: create api key %s: %w", k.ID, err)
	} else if n == 0 {
		return fmt.Errorf("sqlite: api key %s: %w", k.ID, registry.ErrAlreadyExists)
	}
	return nil
}

func (tx *tx) APIKeyByHash(ctx context.Context, hash []byte) (*registry.APIKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	row := tx.q.QueryRowContext(ctx, `SELECT `+apiKeyColumns+` FROM api_keys WHERE hash = ?`, blob(hash))
	k, err := scanAPIKey(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("sqlite: api key by hash: %w", registry.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: api key by hash: %w", err)
	}
	return k, nil
}

func (tx *tx) ListAPIKeys(ctx context.Context) ([]*registry.APIKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// created_at is RFC 3339 in UTC with nanoseconds, so text order is
	// time order.
	rows, err := tx.q.QueryContext(ctx, `SELECT `+apiKeyColumns+` FROM api_keys ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list api keys: %w", err)
	}
	defer rows.Close()
	var list []*registry.APIKey
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: list api keys: %w", err)
		}
		list = append(list, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list api keys: %w", err)
	}
	return list, nil
}

const eventColumns = "seq, fqdn, type, from_state, to_state, reason, actor, occurred_at"

func (tx *tx) AppendEvent(ctx context.Context, e *registry.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	res, err := tx.q.ExecContext(ctx,
		`INSERT INTO events (fqdn, type, from_state, to_state, reason, actor, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		e.FQDN, string(e.Type), string(e.From), string(e.To), string(e.Reason), e.Actor, formatTime(e.At))
	if err != nil {
		return fmt.Errorf("sqlite: append event for %s: %w", e.FQDN, err)
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("sqlite: append event for %s: %w", e.FQDN, err)
	}
	e.Seq = seq
	return nil
}

func (tx *tx) Events(ctx context.Context, fqdn string, before int64, limit int) ([]*registry.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if before <= 0 {
		before = math.MaxInt64
	}
	if limit <= 0 {
		limit = -1
	}
	rows, err := tx.q.QueryContext(ctx,
		`SELECT `+eventColumns+` FROM events WHERE fqdn = ? AND seq < ? ORDER BY seq DESC LIMIT ?`, fqdn, before, limit)
	if err != nil {
		return nil, fmt.Errorf("sqlite: events for %s: %w", fqdn, err)
	}
	defer rows.Close()
	var list []*registry.Event
	for rows.Next() {
		var (
			e                               registry.Event
			typ, from, to, reason, occurred string
		)
		if err := rows.Scan(&e.Seq, &e.FQDN, &typ, &from, &to, &reason, &e.Actor, &occurred); err != nil {
			return nil, fmt.Errorf("sqlite: events for %s: %w", fqdn, err)
		}
		e.Type, e.From, e.To, e.Reason = registry.EventType(typ), registry.State(from), registry.State(to), registry.RevocationReason(reason)
		if e.At, err = parseTime(occurred); err != nil {
			return nil, fmt.Errorf("sqlite: events for %s: occurred_at: %w", fqdn, err)
		}
		list = append(list, &e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: events for %s: %w", fqdn, err)
	}
	return list, nil
}

func (tx *tx) DeleteAPIKey(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	res, err := tx.q.ExecContext(ctx, `DELETE FROM api_keys WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("sqlite: delete api key %s: %w", id, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("sqlite: delete api key %s: %w", id, err)
	} else if n == 0 {
		return fmt.Errorf("sqlite: api key %s: %w", id, registry.ErrNotFound)
	}
	return nil
}

// scanAPIKey reads one api_keys row in apiKeyColumns order into a new APIKey.
func scanAPIKey(row scanner) (*registry.APIKey, error) {
	var (
		k       registry.APIKey
		created string
	)
	if err := row.Scan(&k.ID, &k.Name, &k.Role, &k.Hash, &created); err != nil {
		return nil, err
	}
	var err error
	if k.CreatedAt, err = parseTime(created); err != nil {
		return nil, fmt.Errorf("created_at: %w", err)
	}
	return &k, nil
}

// scanner is the Scan shared by *sql.Row and *sql.Rows.
type scanner interface {
	Scan(dest ...any) error
}

// scanAgent reads one agents row in agentColumns order into a new Agent.
func scanAgent(row scanner) (*registry.Agent, error) {
	var (
		a                            registry.Agent
		state, reason                string
		keySince                     string
		history                      []byte
		created, updated, transition string
	)
	if err := row.Scan(&a.FQDN, &state, &a.OperationalKey.JWK, &keySince, &history, &a.SelfManaged, &reason, &a.LogStream,
		&a.LogHead.Seq, &a.LogHead.Index, &a.LogHead.EventID, &a.LogHead.EntryHash,
		&created, &updated, &transition); err != nil {
		return nil, err
	}
	a.State = registry.State(state)
	a.RevocationReason = registry.RevocationReason(reason)
	var err error
	if a.KeyHistory, err = parseKeyHistory(history); err != nil {
		return nil, fmt.Errorf("key_history: %w", err)
	}
	if a.CreatedAt, err = parseTime(created); err != nil {
		return nil, fmt.Errorf("created_at: %w", err)
	}
	if a.UpdatedAt, err = parseTime(updated); err != nil {
		return nil, fmt.Errorf("updated_at: %w", err)
	}
	if a.LastTransitionAt, err = parseTime(transition); err != nil {
		return nil, fmt.Errorf("last_transition_at: %w", err)
	}
	// A row from before the key_since column has no start for its key;
	// it has been current since the agent was created.
	a.OperationalKey.Since = a.CreatedAt
	if keySince != "" {
		if a.OperationalKey.Since, err = parseTime(keySince); err != nil {
			return nil, fmt.Errorf("key_since: %w", err)
		}
	}
	return &a, nil
}

// storedKey is one former key as the key_history column keeps it: a JSON
// array of these, so a rotation is one column write and the history is
// readable in the file.
type storedKey struct {
	JWK   json.RawMessage `json:"jwk"`
	Since string          `json:"since"`
}

// keyHistory encodes the former keys for the key_history column; none is
// an empty array.
func keyHistory(keys []registry.Key) []byte {
	stored := make([]storedKey, 0, len(keys))
	for _, k := range keys {
		stored = append(stored, storedKey{JWK: k.JWK, Since: formatTime(k.Since)})
	}
	out, _ := json.Marshal(stored)
	return out
}

// parseKeyHistory decodes the key_history column; an empty column, from
// before the column existed, is no history.
func parseKeyHistory(raw []byte) ([]registry.Key, error) {
	if len(raw) == 0 || string(raw) == "[]" {
		return nil, nil
	}
	var stored []storedKey
	if err := json.Unmarshal(raw, &stored); err != nil {
		return nil, err
	}
	keys := make([]registry.Key, 0, len(stored))
	for _, k := range stored {
		since, err := parseTime(k.Since)
		if err != nil {
			return nil, err
		}
		keys = append(keys, registry.Key{JWK: []byte(k.JWK), Since: since})
	}
	return keys, nil
}

// blob makes a nil key storable in a NOT NULL column. A caller cannot tell
// the difference: bytes.Equal treats nil and empty alike.
func blob(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// formatTime stores a timestamp as RFC 3339 text in UTC with nanoseconds,
// the only form that keeps full precision and stays readable in the file.
func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTime(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }
