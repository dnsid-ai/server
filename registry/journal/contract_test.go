package journal_test

import (
	"context"
	"errors"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// The contract every registry.Journal honours. It is here rather than in a
// package of its own because the SQLite journal and the registry's memory
// journal are the only two, and this file runs it against both.

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 0, time.UTC)

func TestMemoryJournal(t *testing.T) {
	runJournal(t, func() registry.Journal { return registry.NewMemoryJournal() })
}

// runJournal runs the contract every registry.Journal honours against the
// journals newJournal returns, each fresh and empty.
func runJournal(t *testing.T, newJournal func() registry.Journal) {
	t.Helper()
	cases := []struct {
		name string
		run  func(t *testing.T, j registry.Journal)
	}{
		{"put, get, list, record an attempt, delete", testJournalRoundTrip},
		{"one pending entry per agent", testJournalOnePerAgent},
		{"unknown agent", testJournalUnknown},
		{"get returns a copy", testJournalCopies},
		{"complete raises the highest index", testJournalComplete},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, newJournal()) })
	}
}

// pendingEntry is a pending ISSUANCE entry for fqdn, as the contract puts
// it.
func pendingEntry(fqdn string) *registry.PendingEntry {
	return &registry.PendingEntry{FQDN: fqdn, Type: dnsidlog.LogEventIssuance, Entry: []byte(`{"lr":"` + fqdn + `"}`), FromSize: 7, MarkedAt: t0}
}

func wantPending(t *testing.T, got, want *registry.PendingEntry) {
	t.Helper()
	assert.Equal(t, want.FQDN, got.FQDN)
	assert.Equal(t, want.Type, got.Type)
	assert.Equal(t, want.Entry, got.Entry)
	assert.Equal(t, want.FromSize, got.FromSize)
	assert.True(t, want.MarkedAt.Equal(got.MarkedAt), "marked at %s, want %s", got.MarkedAt, want.MarkedAt)
	assert.Equal(t, want.Attempts, got.Attempts)
	assert.Equal(t, want.LastError, got.LastError)
}

func testJournalRoundTrip(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	list, err := j.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, list)

	b, a := pendingEntry("b.example.test"), pendingEntry("a.example.test")
	require.NoError(t, j.Put(ctx, b))
	require.NoError(t, j.Put(ctx, a))
	got, err := j.Get(ctx, "b.example.test")
	require.NoError(t, err)
	wantPending(t, got, b)
	list, err = j.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, "a.example.test", list[0].FQDN, "ordered by FQDN")
	assert.Equal(t, "b.example.test", list[1].FQDN)

	require.NoError(t, j.RecordAttempt(ctx, "b.example.test", errors.New("the log is down")))
	require.NoError(t, j.RecordAttempt(ctx, "b.example.test", errors.New("still down")))
	got, err = j.Get(ctx, "b.example.test")
	require.NoError(t, err)
	assert.Equal(t, 2, got.Attempts)
	assert.Equal(t, "still down", got.LastError)

	require.NoError(t, j.Delete(ctx, "b.example.test"))
	_, err = j.Get(ctx, "b.example.test")
	assert.ErrorIs(t, err, registry.ErrNoPendingEntry)
	require.NoError(t, j.Delete(ctx, "b.example.test"), "deleting nothing is not an error")
	list, err = j.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	wantPending(t, list[0], a)
}

func testJournalOnePerAgent(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	require.NoError(t, j.Put(ctx, pendingEntry("a.example.test")))
	second := pendingEntry("a.example.test")
	second.Entry = []byte("another")
	assert.ErrorIs(t, j.Put(ctx, second), registry.ErrPendingEntryExists)
	got, err := j.Get(ctx, "a.example.test")
	require.NoError(t, err)
	wantPending(t, got, pendingEntry("a.example.test"))
}

func testJournalUnknown(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	_, err := j.Get(ctx, "nobody.example.test")
	assert.ErrorIs(t, err, registry.ErrNoPendingEntry)
	assert.ErrorIs(t, j.RecordAttempt(ctx, "nobody.example.test", errors.New("x")), registry.ErrNoPendingEntry)
}

func testJournalCopies(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	e := pendingEntry("a.example.test")
	require.NoError(t, j.Put(ctx, e))
	e.Entry[0] = 'X'
	got, err := j.Get(ctx, "a.example.test")
	require.NoError(t, err)
	got.Entry[1] = 'Y'
	again, err := j.Get(ctx, "a.example.test")
	require.NoError(t, err)
	assert.Equal(t, pendingEntry("a.example.test").Entry, again.Entry)
}

func testJournalComplete(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	_, ok, err := j.HighestIndex(ctx)
	require.NoError(t, err)
	assert.False(t, ok, "a fresh journal has no highest index")

	require.NoError(t, j.Put(ctx, pendingEntry("a.example.test")))
	require.NoError(t, j.Put(ctx, pendingEntry("b.example.test")))
	require.NoError(t, j.Complete(ctx, "a.example.test", 5))
	_, err = j.Get(ctx, "a.example.test")
	assert.ErrorIs(t, err, registry.ErrNoPendingEntry, "complete removes the row")
	highest, ok, err := j.HighestIndex(ctx)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, uint64(5), highest)

	require.NoError(t, j.Complete(ctx, "b.example.test", 3))
	highest, _, err = j.HighestIndex(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(5), highest, "a lower index never lowers it")
	require.NoError(t, j.Complete(ctx, "nobody.example.test", 9), "no row is not an error")
	highest, _, err = j.HighestIndex(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(9), highest)
}
