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

	"github.com/dnsid-ai/server/registry"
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
// agent survives with the new columns at their defaults, and its creation
// time is taken from its last transition.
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
	assert.Empty(t, a.Zone, "an agent from before the zone column has none; the store cannot know it")
	assert.Empty(t, a.StreamID, "an agent from before streams has none until its next move")
	assert.Nil(t, a.Issuance, "and no preparation")
	assert.WithinDuration(t, a.LastTransitionAt, a.CreatedAt, 0, "an agent from before created_at takes its last transition time")
	events, err := s.ListEvents(context.Background(), "a.example.test", 0, 0)
	require.NoError(t, err)
	assert.Empty(t, events, "an agent from before the events table has none; nothing backfills")
}

// TestMigrateAddsEvents writes a database at the version before the
// events table with an agent in it, then opens it: the agent survives,
// has no events, and takes new ones.
func TestMigrateAddsEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	db := openAt(t, path, len(migrations)-1)
	ctx := context.Background()
	_, err := db.ExecContext(ctx,
		`INSERT INTO agents (fqdn, zone, created_at, state, last_transition_at) VALUES ('a.example.test', 'example.test', '2026-10-14T12:00:00Z', 'PROVISIONING', '2026-10-14T12:00:00Z')`)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	s, err := Open(path)
	require.NoError(t, err)
	defer s.Close()
	a, err := s.GetAgent(ctx, "a.example.test")
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, a.State)
	assert.Equal(t, "example.test", a.Zone)

	events, err := s.ListEvents(ctx, "a.example.test", 0, 0)
	require.NoError(t, err)
	assert.Empty(t, events, "an agent from before this step has no events")
	e := &registry.Event{FQDN: "a.example.test", From: dnsidlog.AgentStateProvisioning, To: dnsidlog.AgentStateActive, At: time.Date(2026, time.October, 14, 13, 0, 0, 0, time.UTC)}
	require.NoError(t, s.AppendEvent(ctx, e))
	events, err = s.ListEvents(ctx, "a.example.test", 0, 0)
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Equal(t, e.Sequence, events[0].Sequence)
}

// TestMigrateDropsChallengeColumns writes a database at the version that
// kept the challenge on the agent, with one agent that has an unanswered
// challenge and one that was activated by answering, then opens it: the
// columns are gone, both agents survive in their states, and the one left
// PROVISIONING stays there for step 5.3's ISSUANCE entry to activate.
func TestMigrateDropsChallengeColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	db := openAt(t, path, 4)
	ctx := context.Background()
	for _, stmt := range []string{
		`INSERT INTO agents (fqdn, created_at, state, last_transition_at, challenge_nonce, challenge_expires_at) VALUES ('open.example.test', '2026-10-14T12:00:00Z', 'PROVISIONING', '2026-10-14T12:00:00Z', 'the-nonce', '2026-10-14T12:15:00Z')`,
		`INSERT INTO agents (fqdn, created_at, state, last_transition_at, challenge_nonce, challenge_expires_at) VALUES ('done.example.test', '2026-10-14T11:00:00Z', 'ACTIVE', '2026-10-14T11:30:00Z', 'answered', '2026-10-16T11:00:00Z')`,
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
	done, err := s.GetAgent(ctx, "done.example.test")
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, done.State)

	var columns int
	require.NoError(t, s.db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('agents') WHERE name IN ('challenge_nonce', 'challenge_expires_at')`).Scan(&columns))
	assert.Zero(t, columns, "the challenge columns are dropped")
}
