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

package journal_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/registry/journal"
)

func open(t *testing.T, path string) *journal.Journal {
	t.Helper()
	j, err := journal.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = j.Close() })
	return j
}

func TestJournal(t *testing.T) {
	runJournal(t, func() registry.Journal {
		return open(t, filepath.Join(t.TempDir(), journal.File))
	})
}

func TestJournalSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), journal.File)
	first := open(t, path)
	require.NoError(t, first.Put(ctx, pendingEntry("a.example.test", 0)))
	require.NoError(t, first.RecordAttempt(ctx, "a.example.test", 0, assert.AnError))
	require.NoError(t, first.Put(ctx, pendingEntry("b.example.test", 0)))
	require.NoError(t, first.Complete(ctx, "b.example.test", 0, 6))
	require.NoError(t, first.Close())

	second := open(t, path)
	highest, ok, err := second.HighestIndex(ctx)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, uint64(6), highest, "the highest index survives a reopen")
	queue, err := second.Pending(ctx, "a.example.test")
	require.NoError(t, err)
	require.Len(t, queue, 1)
	got := queue[0]
	assert.Equal(t, pendingEntry("a.example.test", 0).Entry, got.Entry)
	assert.Equal(t, uint64(7), got.FromSize)
	assert.Equal(t, 1, got.Attempts)
	assert.Equal(t, assert.AnError.Error(), got.LastError)
}

// TestJournalIsExclusive: a second open of the same file fails while the
// first holds it, naming the file, and succeeds once it is closed.
// TestJournalRefusesOtherSchema: a journal at a schema version not this
// server's, such as one an earlier build wrote, fails Open.
func TestJournalRefusesOtherSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), journal.File)
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = db.Exec(`PRAGMA user_version = 2`)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	_, err = journal.Open(path)
	require.Error(t, err)
	assert.ErrorContains(t, err, path)
	assert.ErrorContains(t, err, "schema version 2")
}

func TestJournalIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), journal.File)
	first, err := journal.Open(path)
	require.NoError(t, err)

	_, err = journal.Open(path)
	require.Error(t, err)
	assert.ErrorContains(t, err, path+" is in use by another server process")

	require.NoError(t, first.Close())
	second, err := journal.Open(path)
	require.NoError(t, err)
	require.NoError(t, second.Close())
}

// TestJournalKeepsLockAfterCancel: a call whose context ended before it
// ran fails, and the journal still writes and refuses a second open.
func TestJournalKeepsLockAfterCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), journal.File)
	j := open(t, path)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, j.Put(ended, pendingEntry("a.example.test", 0)), context.Canceled)

	require.NoError(t, j.Put(context.Background(), pendingEntry("a.example.test", 0)))
	_, err := journal.Open(path)
	assert.ErrorContains(t, err, "is in use by another server process", "the journal still holds the lock")
}
