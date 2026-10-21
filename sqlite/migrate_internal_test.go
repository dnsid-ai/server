package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// TestMigrateFromEarlierVersion writes a database at the first schema
// version with an agent in it, then opens it: the later steps apply, the
// agent survives with the new columns at their defaults, its creation
// time is taken from its last transition, and the challenges table is
// there.
func TestMigrateFromEarlierVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	require.NoError(t, applyMigration(context.Background(), db, 0))
	_, err = db.ExecContext(context.Background(),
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

	_, err = s.GetChallenge(context.Background(), "a.example.test")
	assert.ErrorIs(t, err, registry.ErrChallengeNotFound)
}
