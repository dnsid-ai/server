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

package sqlite_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/store"
	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/components/store/storetest"
	"github.com/dnsid-ai/server/registry"
)

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 123456789, time.UTC)

func open(t *testing.T, path string) *sqlite.Store {
	t.Helper()
	s, err := sqlite.Open(path)
	require.NoErrorf(t, err, "Open(%s)", path)
	t.Cleanup(func() {
		assert.NoError(t, s.Close(), "Close")
	})
	return s
}

func TestMemoryStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) registry.Store { return open(t, sqlite.Memory) })
}

func TestFileStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) registry.Store {
		return open(t, filepath.Join(t.TempDir(), "registry.db"))
	})
}

// TestFileStoreSurvivesReopen checks that a file-backed store keeps its
// agents across Close and Open, that the schema is applied once, and that
// a time round-trips to the nanosecond in UTC.
func TestFileStoreSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	first, err := sqlite.Open(path)
	require.NoError(t, err)
	want := registry.NewAgent("a.example.test", t0.In(time.FixedZone("plus-two", 2*60*60)))
	require.NoError(t, want.Revoke("keyCompromise", t0.Add(time.Second)))
	require.NoError(t, first.CreateAgent(context.Background(), want))
	require.NoError(t, first.Close())

	second := open(t, path)
	got, err := second.GetAgent(context.Background(), "a.example.test")
	require.NoError(t, err, "GetAgent after reopen")
	assert.Equal(t, dnsidlog.AgentStateRevoked, got.State, "agent after reopen")
	assert.Equal(t, "keyCompromise", got.RevocationReason, "agent after reopen")
	assert.WithinDuration(t, want.LastTransitionAt, got.LastTransitionAt, 0)
	assert.Same(t, time.UTC, got.LastTransitionAt.Location())
}

// TestTimesSortInSQL checks that created_at orders as the times do, with
// x.5s after x.0s, so a query can order agents by when they were made.
func TestTimesSortInSQL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	s := open(t, path)
	whole := t0.Truncate(time.Second)
	for fqdn, at := range map[string]time.Time{
		"a.example.test": whole.Add(time.Second / 2),
		"b.example.test": whole,
		"c.example.test": whole.Add(-time.Nanosecond),
	} {
		a := registry.NewAgent(fqdn, at)
		require.NoError(t, s.CreateAgent(context.Background(), a))
	}

	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	rows, err := db.Query(`SELECT fqdn FROM agents ORDER BY created_at`)
	require.NoError(t, err)
	var got []string
	for rows.Next() {
		var fqdn string
		require.NoError(t, rows.Scan(&fqdn))
		got = append(got, fqdn)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	assert.Equal(t, []string{"c.example.test", "b.example.test", "a.example.test"}, got, "agents by created_at")
}

// TestOpenRefusesOtherSchema: a file at a schema version this server
// neither has nor migrates from fails Open.
func TestOpenRefusesOtherSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = db.Exec(`PRAGMA user_version = 9`)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	_, err = sqlite.Open(path)
	require.ErrorIs(t, err, store.ErrMigrationFailed)
	assert.ErrorContains(t, err, path)
}

// schemaV1 is the agents table at user_version 1, before seq.
const schemaV1 = `CREATE TABLE agents (
	fqdn               TEXT NOT NULL,
	zone               TEXT NOT NULL,
	created_at         INTEGER NOT NULL,
	state              TEXT NOT NULL,
	last_transition_at INTEGER NOT NULL,
	revocation_reason  TEXT NOT NULL,
	name               TEXT NOT NULL,
	capabilities_url   TEXT NOT NULL,
	operational_key    TEXT NOT NULL,
	stream_id          TEXT NOT NULL,
	chain_head         TEXT,
	PRIMARY KEY (fqdn, stream_id)
);
CREATE UNIQUE INDEX agents_live ON agents (fqdn) WHERE state NOT IN ('REVOKED', 'RETIRED');`

// TestOpenMigratesVersion1 checks that Open brings a version 1 file to
// version 2 with its agents, and keeps the agent stored last current.
func TestOpenMigratesVersion1(t *testing.T) {
	ctx := context.Background()
	src := filepath.Join(t.TempDir(), "src.db")
	s, err := sqlite.Open(src)
	require.NoError(t, err)
	for _, stream := range []string{"zzz", "aaa"} {
		a := registry.NewAgent("a.example.test", t0)
		a.StreamID = stream
		require.NoError(t, a.Revoke("cessationOfOperation", t0))
		require.NoError(t, s.CreateAgent(ctx, a))
		if stream == "zzz" {
			require.NoError(t, s.CreateAgent(ctx, registry.NewAgent("c.example.test", t0)))
		}
	}
	require.NoError(t, s.CreateAgent(ctx, registry.NewAgent("b.example.test", t0)))
	require.NoError(t, s.Close())

	// The version 1 file holds the same rows, stored in the same order,
	// with a gap in the rowids where c.example.test was deleted.
	path := filepath.Join(t.TempDir(), "registry.db")
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	_, err = db.Exec(schemaV1)
	require.NoError(t, err)
	_, err = db.Exec(`ATTACH DATABASE ? AS src`, src)
	require.NoError(t, err)
	const cols = `fqdn, zone, created_at, state, last_transition_at, revocation_reason, name, capabilities_url, operational_key, stream_id, chain_head`
	for _, q := range []string{
		`INSERT INTO agents (` + cols + `) SELECT ` + cols + ` FROM src.agents ORDER BY seq`,
		`DETACH DATABASE src`,
		`DELETE FROM agents WHERE fqdn = 'c.example.test'`,
		`PRAGMA user_version = 1`,
	} {
		_, err := db.Exec(q)
		require.NoError(t, err, q)
	}
	require.NoError(t, db.Close())

	m := open(t, path)
	got, err := m.GetAgent(ctx, "a.example.test")
	require.NoError(t, err)
	assert.Equal(t, "aaa", got.StreamID, "the agent stored last")
	all, err := m.ListAgents(ctx, registry.ListQuery{States: []dnsidlog.AgentState{dnsidlog.AgentStatePending, dnsidlog.AgentStateRevoked}})
	require.NoError(t, err)
	assert.Len(t, all, 3, "every agent")

	// Each row's seq is the rowid it had.
	check, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = check.Close() })
	rows, err := check.Query(`SELECT fqdn || '/' || stream_id, seq FROM agents`)
	require.NoError(t, err)
	seqs := map[string]int{}
	for rows.Next() {
		var row string
		var seq int
		require.NoError(t, rows.Scan(&row, &seq))
		seqs[row] = seq
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	assert.Equal(t, map[string]int{"a.example.test/zzz": 1, "a.example.test/aaa": 3, "b.example.test/": 4}, seqs)

	next := registry.NewAgent("a.example.test", t0.Add(-time.Hour))
	next.StreamID = "new"
	require.NoError(t, m.CreateAgent(ctx, next))
	got, err = m.GetAgent(ctx, "a.example.test")
	require.NoError(t, err)
	assert.Equal(t, "new", got.StreamID, "a registration after the migration")

	var version int
	require.NoError(t, check.QueryRow(`PRAGMA user_version`).Scan(&version))
	assert.Equal(t, 2, version)
}

// TestOpenMigrationFailsWhole checks that a migration that cannot commit,
// here because a reader holds the file, fails Open with ErrMigrationFailed
// and leaves the file at version 1 for the next Open.
func TestOpenMigrationFailsWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	raw.SetMaxOpenConns(1)
	for _, q := range []string{schemaV1, `PRAGMA user_version = 1`} {
		_, err := raw.Exec(q)
		require.NoError(t, err, q)
	}

	reader, err := raw.Begin()
	require.NoError(t, err)
	var n int
	require.NoError(t, reader.QueryRow(`SELECT count(*) FROM agents`).Scan(&n))
	_, err = sqlite.Open(path)
	require.ErrorIs(t, err, store.ErrMigrationFailed)
	require.NoError(t, reader.Rollback())

	open(t, path)
}

// TestCopyKeepsCurrent checks that a table copied in (fqdn, stream_id)
// order, as a rebuild might copy it, keeps the agent stored last current.
func TestCopyKeepsCurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	s, err := sqlite.Open(path)
	require.NoError(t, err)
	for _, stream := range []string{"zzz", "aaa"} {
		a := registry.NewAgent("a.example.test", t0)
		a.StreamID = stream
		require.NoError(t, a.Revoke("cessationOfOperation", t0))
		require.NoError(t, s.CreateAgent(context.Background(), a))
	}
	require.NoError(t, s.Close())

	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	for _, q := range []string{
		`CREATE TABLE copied AS SELECT * FROM agents ORDER BY fqdn, stream_id`,
		`DROP TABLE agents`,
		`ALTER TABLE copied RENAME TO agents`,
	} {
		_, err := db.Exec(q)
		require.NoError(t, err, q)
	}
	require.NoError(t, db.Close())

	got, err := open(t, path).GetAgent(context.Background(), "a.example.test")
	require.NoError(t, err)
	assert.Equal(t, "aaa", got.StreamID, "the agent stored last")
}

// TestMemoryStoresAreSeparate checks that two Memory stores do not share a
// database.
func TestMemoryStoresAreSeparate(t *testing.T) {
	a, b := open(t, sqlite.Memory), open(t, sqlite.Memory)
	require.NoError(t, a.CreateAgent(context.Background(), registry.NewAgent("a.example.test", t0)))
	_, err := b.GetAgent(context.Background(), "a.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound, "GetAgent on the other store")
}

// TestConcurrent hammers one store from many goroutines under the race
// detector. Each goroutine creates its own agent in a transaction and
// reads a shared one outside it.
func TestConcurrent(t *testing.T) {
	s := open(t, sqlite.Memory)
	require.NoError(t, s.CreateAgent(context.Background(), registry.NewAgent("shared.example.test", t0)))
	const n = 32
	var wg sync.WaitGroup
	errs := make(chan error, 2*n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fqdn := fmt.Sprintf("agent-%d.example.test", i)
			errs <- s.InTransaction(context.Background(), func(tx registry.Store) error {
				if err := tx.CreateAgent(context.Background(), registry.NewAgent(fqdn, t0)); err != nil {
					return err
				}
				_, err := tx.GetAgent(context.Background(), "shared.example.test")
				return err
			})
			_, err := s.GetAgent(context.Background(), "shared.example.test")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		assert.NoError(t, err)
	}
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Len(t, all, n+1)
}

// TestPanicRollsBack checks that a transaction whose fn panics leaves the
// store as it was and releases the connection.
func TestPanicRollsBack(t *testing.T) {
	s := open(t, sqlite.Memory)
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
