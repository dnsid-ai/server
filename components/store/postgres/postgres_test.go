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
	"os"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/store"
	"github.com/dnsid-ai/server/components/store/postgres"
	"github.com/dnsid-ai/server/components/store/postgres/postgrestest"
	"github.com/dnsid-ai/server/components/store/storetest"
	"github.com/dnsid-ai/server/registry"
)

func TestMain(m *testing.M) {
	os.Exit(postgrestest.Main(m))
}

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 123456000, time.UTC)

// reset drops the store's tables, so the next Open starts empty.
func reset(t *testing.T, connection string) {
	t.Helper()
	db, err := sql.Open("pgx", connection)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`DROP TABLE IF EXISTS agents, metastate`)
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
	connection := postgrestest.NewDatabase(t)
	storetest.Run(t, func(t *testing.T) registry.Store {
		reset(t, connection)
		return open(t, connection)
	})
}

// TestReopenKeepsAgents checks that a store keeps its agents across Close
// and Open, that the schema is created once, and that a time round-trips
// to the microsecond in UTC.
func TestReopenKeepsAgents(t *testing.T) {
	connection := postgrestest.NewDatabase(t)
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
}

// TestOpenRefusesOtherSchema: a database at another schema version fails
// Open.
func TestOpenRefusesOtherSchema(t *testing.T) {
	connection := postgrestest.NewDatabase(t)
	open(t, connection)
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
	connection := postgrestest.NewDatabase(t)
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

// TestOpenHidesPassword checks that a failed Open does not repeat the
// password the connection string holds.
func TestOpenHidesPassword(t *testing.T) {
	const secret = "s3cret-password"
	_, err := postgres.Open(context.Background(), "postgres://postgres:"+secret+"@127.0.0.1:1/postgres?sslmode=disable&connect_timeout=1")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secret)
}

// TestPanicRollsBack checks that a transaction whose fn panics leaves the
// store as it was.
func TestPanicRollsBack(t *testing.T) {
	s := open(t, postgrestest.NewDatabase(t))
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
