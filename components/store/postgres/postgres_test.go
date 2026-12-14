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
	"fmt"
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

// testDatabaseEnv names a database the tests may wipe. Without it the
// tests start a container from testImage, and fail when they cannot.
const (
	testDatabaseEnv = "DNSID_TEST_POSTGRES"
	testImage       = "postgres:18-alpine"
)

// connection is the database every test shares, set by TestMain.
var connection string

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	connection = os.Getenv(testDatabaseEnv)
	if connection == "" {
		ctx := context.Background()
		c, err := testcontainers.Run(ctx, testImage,
			testcontainers.WithEnv(map[string]string{"POSTGRES_PASSWORD": "test"}),
			testcontainers.WithExposedPorts("5432/tcp"),
			// The image starts the server twice, the first time to run its
			// init scripts, so the second ready line means it is up.
			testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2)),
		)
		defer func() { _ = testcontainers.TerminateContainer(c) }()
		if err != nil {
			fmt.Fprintf(os.Stderr, "postgres tests need %s or Docker: %v\n", testDatabaseEnv, err)
			return 1
		}
		host, err := c.Host(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		port, err := c.MappedPort(ctx, "5432/tcp")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		connection = dsn(host, port.Port())
	}
	return m.Run()
}

func dsn(host, port string) string {
	return fmt.Sprintf("postgres://postgres:test@%s:%s/postgres?sslmode=disable", host, port)
}

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 123456000, time.UTC)

// reset drops the store's tables, so the next Open starts empty.
func reset(t *testing.T) {
	t.Helper()
	db, err := sql.Open("pgx", connection)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`DROP TABLE IF EXISTS agents, metastate`)
	require.NoError(t, err)
}

// open opens a store on the shared database and closes it when t ends.
func open(t *testing.T) *postgres.Store {
	t.Helper()
	s, err := postgres.Open(context.Background(), connection)
	require.NoError(t, err, "Open")
	t.Cleanup(func() {
		assert.NoError(t, s.Close(), "Close")
	})
	return s
}

func TestStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) registry.Store {
		reset(t)
		return open(t)
	})
}

// TestReopenKeepsAgents checks that a store keeps its agents across Close
// and Open, that the schema is created once, and that a time round-trips
// to the microsecond in UTC.
func TestReopenKeepsAgents(t *testing.T) {
	reset(t)
	first, err := postgres.Open(context.Background(), connection)
	require.NoError(t, err)
	want := registry.NewAgent("a.example.test", t0.In(time.FixedZone("plus-two", 2*60*60)))
	require.NoError(t, want.Revoke("keyCompromise", t0.Add(time.Second)))
	require.NoError(t, first.CreateAgent(context.Background(), want))
	require.NoError(t, first.Close())

	got, err := open(t).GetAgent(context.Background(), "a.example.test")
	require.NoError(t, err, "GetAgent after reopen")
	assert.Equal(t, dnsidlog.AgentStateRevoked, got.State, "agent after reopen")
	assert.Equal(t, "keyCompromise", got.RevocationReason, "agent after reopen")
	assert.WithinDuration(t, want.LastTransitionAt, got.LastTransitionAt, 0)
	assert.Same(t, time.UTC, got.LastTransitionAt.Location())
}

// TestOpenRefusesOtherSchema: a database at another schema version fails
// Open.
func TestOpenRefusesOtherSchema(t *testing.T) {
	reset(t)
	open(t)
	db, err := sql.Open("pgx", connection)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`UPDATE metastate SET v = '{"version": 9}' WHERE k = 'schema'`)
	require.NoError(t, err)

	_, err = postgres.Open(context.Background(), connection)
	require.ErrorIs(t, err, store.ErrMigrationFailed)
	assert.ErrorContains(t, err, "schema version 9")
}

// TestOpenSchemaFailsWhole checks that a schema that cannot be created,
// here because a table named agents is already there, fails Open with
// ErrMigrationFailed and creates nothing.
func TestOpenSchemaFailsWhole(t *testing.T) {
	reset(t)
	db, err := sql.Open("pgx", connection)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`CREATE TABLE agents (fqdn TEXT)`)
	require.NoError(t, err)

	_, err = postgres.Open(context.Background(), connection)
	require.ErrorIs(t, err, store.ErrMigrationFailed)
	var metastate sql.NullString
	require.NoError(t, db.QueryRow(`SELECT to_regclass('metastate')::text`).Scan(&metastate))
	assert.False(t, metastate.Valid, "metastate after a failed Open")
}

// TestOpenHidesConnection checks that a failed Open does not repeat the
// connection string, which can hold a password.
func TestOpenHidesConnection(t *testing.T) {
	const secret = "s3cret-password"
	_, err := postgres.Open(context.Background(), "postgres://postgres:"+secret+"@127.0.0.1:1/postgres?sslmode=disable&connect_timeout=1")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secret)
}

// TestPanicRollsBack checks that a transaction whose fn panics leaves the
// store as it was.
func TestPanicRollsBack(t *testing.T) {
	reset(t)
	s := open(t)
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
}
