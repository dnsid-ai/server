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

package postgres_test

import (
	"context"
	"database/sql"
	"net"
	"os"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/dnsid-ai/server/components/store"
	"github.com/dnsid-ai/server/components/store/postgres"
	"github.com/dnsid-ai/server/components/store/storetest"
	"github.com/dnsid-ai/server/registry"
)

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 123456000, time.UTC)

// newDatabase returns the database DNSID_TEST_POSTGRES names, emptied,
// or else one in a container it starts for t and stops when t ends.
func newDatabase(t *testing.T) string {
	t.Helper()
	connection := os.Getenv("DNSID_TEST_POSTGRES")
	if connection == "" {
		connection = startPostgres(t)
	}
	reset(t, connection)
	return connection
}

func startPostgres(t *testing.T) string {
	t.Helper()
	c, err := testcontainers.Run(t.Context(), "postgres:18-alpine",
		testcontainers.WithEnv(map[string]string{"POSTGRES_PASSWORD": "test"}),
		testcontainers.WithExposedPorts("5432/tcp"),
		// The image starts the server twice, the first time to run its
		// init scripts, so the second ready line means it is up.
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2)),
	)
	testcontainers.CleanupContainer(t, c)
	require.NoError(t, err, "postgres tests need DNSID_TEST_POSTGRES or Docker")
	host, err := c.Host(t.Context())
	require.NoError(t, err)
	port, err := c.MappedPort(t.Context(), "5432/tcp")
	require.NoError(t, err)
	return "postgres://postgres:test@" + net.JoinHostPort(host, port.Port()) + "/postgres?sslmode=disable"
}

// sqlDB opens the database for a test's own SQL and closes it when t ends.
func sqlDB(t *testing.T, connection string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", connection)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// reset drops the store's tables, so the next Open starts empty.
func reset(t *testing.T, connection string) {
	t.Helper()
	_, err := sqlDB(t, connection).ExecContext(t.Context(), `DROP TABLE IF EXISTS agents, metastate`)
	require.NoError(t, err)
}

// open opens a store on the database and closes it when t ends.
func open(t *testing.T, connection string) *postgres.Store {
	t.Helper()
	s, err := postgres.Open(context.Background(), connection)
	require.NoError(t, err, "Open")
	t.Cleanup(func() {
		assert.NoError(t, s.Close(), "Close")
	})
	return s
}

// TestStore runs every case on one database, dropping the tables first.
func TestStore(t *testing.T) {
	connection := newDatabase(t)
	storetest.Run(t, func(t *testing.T) registry.Store {
		reset(t, connection)
		return open(t, connection)
	})
}

// TestReopenKeepsAgents checks that a store keeps its agents across Close
// and Open, that the schema is created once, and that times round-trip to
// the microsecond in UTC.
func TestReopenKeepsAgents(t *testing.T) {
	connection := newDatabase(t)
	first, err := postgres.Open(context.Background(), connection)
	require.NoError(t, err)
	want := registry.NewAgent("a.example.test", t0.In(time.FixedZone("plus-two", 2*60*60)))
	require.NoError(t, want.Revoke("keyCompromise", t0.Add(time.Second)))
	require.NoError(t, first.CreateAgent(context.Background(), want))
	require.NoError(t, first.Close())

	got, err := open(t, connection).GetAgent(context.Background(), "a.example.test")
	require.NoError(t, err, "GetAgent after reopen")
	assert.Equal(t, dnsidlog.AgentStateRevoked, got.State, "agent after reopen")
	assert.Equal(t, "keyCompromise", got.RevocationReason, "agent after reopen")
	assert.WithinDuration(t, want.LastTransitionAt, got.LastTransitionAt, 0)
	assert.Same(t, time.UTC, got.LastTransitionAt.Location())
	assert.WithinDuration(t, want.CreatedAt, got.CreatedAt, 0)
	assert.Same(t, time.UTC, got.CreatedAt.Location())
}

// TestOpenRefusesOtherSchema: a database at another schema version fails
// Open.
func TestOpenRefusesOtherSchema(t *testing.T) {
	connection := newDatabase(t)
	open(t, connection)
	_, err := sqlDB(t, connection).ExecContext(t.Context(), `UPDATE metastate SET v = '{"version": 9}' WHERE k = 'schema'`)
	require.NoError(t, err)

	_, err = postgres.Open(context.Background(), connection)
	require.ErrorIs(t, err, store.ErrMigrationFailed)
	assert.ErrorContains(t, err, "schema version 9")
}

// TestOpenSchemaFailsWhole checks that a schema that cannot be created,
// here because a table named agents is already there, fails Open with
// ErrMigrationFailed and creates nothing.
func TestOpenSchemaFailsWhole(t *testing.T) {
	connection := newDatabase(t)
	db := sqlDB(t, connection)
	_, err := db.ExecContext(t.Context(), `CREATE TABLE agents (fqdn TEXT)`)
	require.NoError(t, err)

	_, err = postgres.Open(context.Background(), connection)
	require.ErrorIs(t, err, store.ErrMigrationFailed)
	var metastate sql.NullString
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT to_regclass('metastate')::text`).Scan(&metastate))
	assert.False(t, metastate.Valid, "metastate after a failed Open")
}

// TestOpenHidesPassword checks that a failed Open, on a closed port or a
// connection string it cannot parse, does not repeat the password.
func TestOpenHidesPassword(t *testing.T) {
	const secret = "s3cret-password"
	for _, connection := range []string{
		"postgres://postgres:" + secret + "@127.0.0.1:1/postgres?sslmode=disable",
		"postgres://postgres:" + secret + "@127.0.0.1:notaport/postgres",
		"host=127.0.0.1 port=x password=" + secret,
	} {
		_, err := postgres.Open(context.Background(), connection)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), secret)
	}
}

// TestPanicRollsBack checks that a transaction whose fn panics leaves the
// store as it was and ends, so no session is left in it.
func TestPanicRollsBack(t *testing.T) {
	connection := newDatabase(t)
	s := open(t, connection)
	assert.Panics(t, func() {
		_ = s.InTransaction(context.Background(), func(tx registry.Store) error {
			if err := tx.CreateAgent(context.Background(), registry.NewAgent("a.example.test", t0)); err != nil {
				return err
			}
			panic("boom")
		})
	}, "InTransaction swallowed the panic")
	_, err := s.GetAgent(context.Background(), "a.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound, "GetAgent after a panicking transaction")
	var open int
	require.NoError(t, sqlDB(t, connection).QueryRowContext(t.Context(),
		`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state LIKE 'idle in transaction%'`).Scan(&open))
	assert.Zero(t, open, "sessions left in a transaction")
}
