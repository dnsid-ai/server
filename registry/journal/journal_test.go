package journal_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/store/storetest"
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
	storetest.RunJournal(t, func() registry.Journal {
		return open(t, filepath.Join(t.TempDir(), journal.File))
	})
}

func TestJournalSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), journal.File)
	first := open(t, path)
	require.NoError(t, first.Put(ctx, storetest.PendingEntry("a.example.test")))
	require.NoError(t, first.RecordAttempt(ctx, "a.example.test", assert.AnError))
	require.NoError(t, first.Put(ctx, storetest.PendingEntry("b.example.test")))
	require.NoError(t, first.Complete(ctx, "b.example.test", 6))
	require.NoError(t, first.Close())

	second := open(t, path)
	highest, ok, err := second.HighestIndex(ctx)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, uint64(6), highest, "the highest index survives a reopen")
	got, err := second.Get(ctx, "a.example.test")
	require.NoError(t, err)
	assert.Equal(t, storetest.PendingEntry("a.example.test").Entry, got.Entry)
	assert.Equal(t, uint64(7), got.FromSize)
	assert.Equal(t, 1, got.Attempts)
	assert.Equal(t, assert.AnError.Error(), got.LastError)
}

// TestJournalIsExclusive: a second open of the same file fails while the
// first holds it, naming the file, and succeeds once it is closed.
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

// TestJournalKeepsLockAfterCancel: calls whose context ended still run,
// so no query is interrupted and the lock is never dropped with its
// connection.
func TestJournalKeepsLockAfterCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), journal.File)
	j := open(t, path)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, j.Put(ended, storetest.PendingEntry("a.example.test")))
	_, err := j.Get(ended, "a.example.test")
	require.NoError(t, err)
	_, err = j.List(ended)
	require.NoError(t, err)

	_, err = journal.Open(path)
	assert.ErrorContains(t, err, "is in use by another server process", "the first journal still holds the lock")
}
