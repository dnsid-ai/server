package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// openAt writes a database at path with the first n migration steps
// applied, returning it open for the caller to seed.
func openAt(t *testing.T, path string, n int) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	for i := range n {
		require.NoError(t, applyMigration(context.Background(), db, i), "step %d", i+1)
	}
	return db
}

// TestMigrateFromEarlierVersion writes a database at the first schema
// version with an agent in it, then opens it: the later steps apply, the
// agent survives with the new columns at their defaults, its creation
// time is taken from its last transition, and it has no challenge.
func TestMigrateFromEarlierVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	db := openAt(t, path, 1)
	_, err := db.ExecContext(context.Background(),
		`INSERT INTO agents (fqdn, state, last_transition_at, revocation_reason) VALUES ('a.example.test', 'ACTIVE', '2026-10-14T12:00:00Z', '')`)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	s, err := Open(path)
	require.NoError(t, err)
	defer s.Close()
	var version int
	require.NoError(t, s.db.QueryRowContext(context.Background(), `PRAGMA user_version`).Scan(&version))
	assert.Equal(t, len(migrations), version)

	a, err := s.GetAgent(context.Background(), "a.example.test")
	require.NoError(t, err)
	assert.Empty(t, a.Name)
	assert.Empty(t, a.CapabilitiesURL)
	assert.True(t, a.OperationalKey.IsZero())
	assert.WithinDuration(t, a.LastTransitionAt, a.CreatedAt, 0, "an agent from before created_at takes its last transition time")
	assert.Nil(t, a.Challenge)
}

// TestMigrateFoldsChallenges writes a database at the version before the
// challenge joined the agent, with one agent that has a challenge row and
// one that has none, then opens it: the open challenge is on its agent,
// the other agent has none, and the challenges table is gone.
func TestMigrateFoldsChallenges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	db := openAt(t, path, 3)
	ctx := context.Background()
	for _, stmt := range []string{
		`INSERT INTO agents (fqdn, created_at, state, last_transition_at) VALUES ('open.example.test', '2026-10-14T12:00:00Z', 'PROVISIONING', '2026-10-14T12:00:00Z')`,
		`INSERT INTO agents (fqdn, created_at, state, last_transition_at) VALUES ('done.example.test', '2026-10-14T11:00:00Z', 'ACTIVE', '2026-10-14T11:30:00Z')`,
		`INSERT INTO challenges (fqdn, nonce, expires_at) VALUES ('open.example.test', 'the-nonce', '2026-10-14T12:15:00Z')`,
	} {
		_, err := db.ExecContext(ctx, stmt)
		require.NoError(t, err, stmt)
	}
	require.NoError(t, db.Close())

	s, err := Open(path)
	require.NoError(t, err)
	defer s.Close()

	open, err := s.GetAgent(ctx, "open.example.test")
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, open.State)
	require.NotNil(t, open.Challenge, "the open challenge moved to its agent")
	assert.Equal(t, "the-nonce", open.Challenge.Nonce)
	assert.WithinDuration(t, time.Date(2026, time.October, 14, 12, 15, 0, 0, time.UTC), open.Challenge.ExpiresAt, 0)

	done, err := s.GetAgent(ctx, "done.example.test")
	require.NoError(t, err)
	assert.Nil(t, done.Challenge, "an agent with no challenge row has none")

	var tables int
	require.NoError(t, s.db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'challenges'`).Scan(&tables))
	assert.Zero(t, tables, "the challenges table is dropped")
}
