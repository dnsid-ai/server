package journal_test

import (
	"context"
	"errors"
	"fmt"
	"math"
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

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 123456789, time.UTC)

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
		{"put, pending, list, record an attempt", testJournalRoundTrip},
		{"a queue per agent, in sequence order", testJournalQueue},
		{"unknown agent", testJournalUnknown},
		{"pending returns a copy", testJournalCopies},
		{"complete raises the highest index", testJournalComplete},
		{"record a bound before append", testJournalScanBound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, newJournal()) })
	}
}

// pendingEntry is a pending entry for fqdn at seq, as the contract puts
// it: an ISSUANCE at 0, a REVOCATION after.
func pendingEntry(fqdn string, seq uint64) *registry.PendingEntry {
	typ := dnsidlog.LogEventIssuance
	if seq > 0 {
		typ = dnsidlog.LogEventRevocation
	}
	return &registry.PendingEntry{FQDN: fqdn, Sequence: seq, Type: typ, Entry: []byte(fmt.Sprintf(`{"lr":%q,"seq":%d}`, fqdn, seq)), FromSize: 7, MarkedAt: t0}
}

func wantPending(t *testing.T, got, want *registry.PendingEntry) {
	t.Helper()
	assert.Equal(t, want.FQDN, got.FQDN)
	assert.Equal(t, want.Sequence, got.Sequence)
	assert.Equal(t, want.Type, got.Type)
	assert.Equal(t, want.Entry, got.Entry)
	assert.Equal(t, want.FromSize, got.FromSize)
	assert.True(t, want.MarkedAt.Equal(got.MarkedAt), "marked at %s, want %s", got.MarkedAt, want.MarkedAt)
	assert.Equal(t, want.Attempts, got.Attempts)
	assert.Equal(t, want.LastError, got.LastError)
}

func testJournalScanBound(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	e := pendingEntry("a.example.test", 0)
	e.FromSize = -1
	require.NoError(t, j.Put(ctx, e))
	got, err := j.Pending(ctx, e.FQDN)
	require.NoError(t, err)
	require.Len(t, got, 1)
	wantPending(t, got[0], e)
	require.NoError(t, j.SetFromSize(ctx, e.FQDN, e.Sequence, 12))
	got, err = j.Pending(ctx, e.FQDN)
	require.NoError(t, err)
	e.FromSize = 12
	wantPending(t, got[0], e)
	assert.ErrorIs(t, j.SetFromSize(ctx, "absent.example.test", 0, 12), registry.ErrNoPendingEntry)
	assert.Error(t, j.SetFromSize(ctx, e.FQDN, e.Sequence, math.MaxUint64))
	got, err = j.Pending(ctx, e.FQDN)
	require.NoError(t, err)
	wantPending(t, got[0], e)
}

func testJournalRoundTrip(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	list, err := j.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, list)

	b, a := pendingEntry("b.example.test", 0), pendingEntry("a.example.test", 0)
	require.NoError(t, j.Put(ctx, b))
	require.NoError(t, j.Put(ctx, a))
	got, err := j.Pending(ctx, "b.example.test")
	require.NoError(t, err)
	require.Len(t, got, 1)
	wantPending(t, got[0], b)

	require.NoError(t, j.RecordAttempt(ctx, "b.example.test", 0, errors.New("the log is down")))
	require.NoError(t, j.RecordAttempt(ctx, "b.example.test", 0, errors.New("still down")))
	got, err = j.Pending(ctx, "b.example.test")
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, 2, got[0].Attempts)
	assert.Equal(t, "still down", got[0].LastError)
}

func testJournalQueue(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	require.NoError(t, j.Put(ctx, pendingEntry("b.example.test", 1)))
	require.NoError(t, j.Put(ctx, pendingEntry("b.example.test", 0)))
	require.NoError(t, j.Put(ctx, pendingEntry("a.example.test", 0)))
	taken := pendingEntry("b.example.test", 1)
	taken.Entry = []byte("another")
	assert.ErrorIs(t, j.Put(ctx, taken), registry.ErrPendingEntryExists)

	queue, err := j.Pending(ctx, "b.example.test")
	require.NoError(t, err)
	require.Len(t, queue, 2)
	wantPending(t, queue[0], pendingEntry("b.example.test", 0))
	wantPending(t, queue[1], pendingEntry("b.example.test", 1))

	list, err := j.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 3)
	for i, want := range []*registry.PendingEntry{pendingEntry("a.example.test", 0), pendingEntry("b.example.test", 0), pendingEntry("b.example.test", 1)} {
		wantPending(t, list[i], want)
	}

	require.NoError(t, j.RecordAttempt(ctx, "b.example.test", 1, errors.New("refused")))
	queue, err = j.Pending(ctx, "b.example.test")
	require.NoError(t, err)
	assert.Equal(t, 0, queue[0].Attempts, "the other entry's count is its own")
	assert.Equal(t, 1, queue[1].Attempts)

	require.NoError(t, j.Complete(ctx, "b.example.test", 0, 3))
	queue, err = j.Pending(ctx, "b.example.test")
	require.NoError(t, err)
	require.Len(t, queue, 1, "complete removes one entry")
	assert.Equal(t, uint64(1), queue[0].Sequence)
}

func testJournalUnknown(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	queue, err := j.Pending(ctx, "nobody.example.test")
	require.NoError(t, err)
	assert.Empty(t, queue)
	assert.ErrorIs(t, j.RecordAttempt(ctx, "nobody.example.test", 0, errors.New("x")), registry.ErrNoPendingEntry)
	require.NoError(t, j.Put(ctx, pendingEntry("a.example.test", 0)))
	assert.ErrorIs(t, j.RecordAttempt(ctx, "a.example.test", 1, errors.New("x")), registry.ErrNoPendingEntry)
}

func testJournalCopies(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	e := pendingEntry("a.example.test", 0)
	require.NoError(t, j.Put(ctx, e))
	e.Entry[0] = 'X'
	got, err := j.Pending(ctx, "a.example.test")
	require.NoError(t, err)
	got[0].Entry[1] = 'Y'
	again, err := j.Pending(ctx, "a.example.test")
	require.NoError(t, err)
	assert.Equal(t, pendingEntry("a.example.test", 0).Entry, again[0].Entry)
}

func testJournalComplete(t *testing.T, j registry.Journal) {
	ctx := context.Background()
	_, ok, err := j.HighestIndex(ctx)
	require.NoError(t, err)
	assert.False(t, ok, "a fresh journal has no highest index")

	require.NoError(t, j.Put(ctx, pendingEntry("a.example.test", 0)))
	require.NoError(t, j.Put(ctx, pendingEntry("b.example.test", 0)))
	require.NoError(t, j.Complete(ctx, "a.example.test", 0, 5))
	queue, err := j.Pending(ctx, "a.example.test")
	require.NoError(t, err)
	assert.Empty(t, queue, "complete removes the row")
	highest, ok, err := j.HighestIndex(ctx)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, uint64(5), highest)

	require.NoError(t, j.Complete(ctx, "b.example.test", 0, 3))
	highest, _, err = j.HighestIndex(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(5), highest, "a lower index never lowers it")
	require.NoError(t, j.Complete(ctx, "nobody.example.test", 0, 9), "no row is not an error")
	highest, _, err = j.HighestIndex(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(9), highest)
}
