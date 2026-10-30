package registry_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/registry"
)

// countingLog wraps a real log, counting the queue and await steps; Find
// sleeps for findDelay first when it is set.
type countingLog struct {
	*tessera.Log
	queues, awaits atomic.Int32
	findDelay      time.Duration
}

func (l *countingLog) Queue(ctx context.Context, entry []byte) (uint64, error) {
	l.queues.Add(1)
	return l.Log.Queue(ctx, entry)
}

func (l *countingLog) Await(ctx context.Context, index uint64) error {
	l.awaits.Add(1)
	return l.Log.Await(ctx, index)
}

func (l *countingLog) Find(ctx context.Context, fqdn string, from uint64) ([]registry.LoggedEntry, error) {
	time.Sleep(l.findDelay)
	return l.Log.Find(ctx, fqdn, from)
}

// preparedAgents registers n agents and returns each name with its
// countersigned ISSUANCE entry, and the options the registry was built with.
func preparedAgents(t *testing.T, l registry.TransparencyLog, j registry.Journal, n int) (*registry.Registry, registry.Store, registry.Options, []string, [][]byte) {
	t.Helper()
	ctx := context.Background()
	store := memoryStore(t)
	opts := registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: dnsmemory.New("agents.example.test"), TransparencyLog: l, Journal: j}
	r := newRegistry(t, store, opts)
	key, _ := publicJWK(t)
	names, entries := make([]string, n), make([][]byte, n)
	for i := range n {
		names[i] = fmt.Sprintf("agent%d.agents.example.test", i)
		_, err := r.Create(ctx, registry.CreateRequest{Domain: names[i], OperationalKey: key})
		require.NoError(t, err)
		prepared, _, err := r.PrepareIssuance(ctx, names[i])
		require.NoError(t, err)
		entries[i] = countersign(t, entryLR(t, prepared), prepared, operationalProvider(t))
	}
	return r, store, opts, names, entries
}

// TestLogWriterBatches: submits that arrive together are queued as one
// batch with one checkpoint wait, and each caller gets its own entry's
// index, accepted, as a lone submit does.
func TestLogWriterBatches(t *testing.T) {
	ctx := context.Background()
	l := &countingLog{Log: openLog(t)}
	r, store, _, names, entries := preparedAgents(t, l, nil, 5)

	results := make([]*registry.Issuance, len(names))
	var wg sync.WaitGroup
	for i := range names {
		wg.Go(func() {
			result, appended, err := r.Activate(ctx, names[i], entries[i])
			assert.NoError(t, err)
			assert.True(t, appended)
			results[i] = result
		})
	}
	wg.Wait()
	assert.Equal(t, int32(5), l.queues.Load())
	assert.Equal(t, int32(1), l.awaits.Load(), "one checkpoint wait covers the batch")

	seen := map[uint64]bool{}
	for i, result := range results {
		require.NotNil(t, result)
		assert.Equal(t, registry.IssuanceAccepted, result.State)
		assert.False(t, seen[result.Index], "each entry has its own index")
		seen[result.Index] = true
		agent, err := store.GetAgent(ctx, names[i])
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
	}
	assertLogSize(t, l, 5)
}

// TestLogWriterOutlivesCaller: an entry whose caller stopped waiting is
// appended once and finished by the writer, its row completed, and a pass
// meanwhile appends nothing.
func TestLogWriterOutlivesCaller(t *testing.T) {
	ctx := context.Background()
	l := &countingLog{Log: openLog(t), findDelay: 250 * time.Millisecond}
	j := registry.NewMemoryJournal()
	r, store, _, names, entries := preparedAgents(t, l, j, 1)
	registry.SetResumeTimeout(r, 300*time.Millisecond)

	_, _, err := r.Activate(ctx, names[0], entries[0])
	require.ErrorIs(t, err, registry.ErrEntryIndeterminate)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	l.findDelay = 0
	_, err = r.ResumePending(ctx)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		agent, err := store.GetAgent(ctx, names[0])
		return err == nil && agent.State == dnsidlog.AgentStateActive
	}, 2*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		left, err := j.List(ctx)
		return err == nil && len(left) == 0
	}, time.Second, 10*time.Millisecond, "the writer completes the row")
	_, err = r.ResumePending(ctx)
	require.NoError(t, err)
	assert.Equal(t, int32(1), l.queues.Load(), "the entry is queued once")
	assertLogSize(t, l, 1)
}

// TestLogWriterClosed: after Close, a submit's entry stays in the journal
// with nothing appended, and a registry over the same journal and log
// finishes it on its pass.
func TestLogWriterClosed(t *testing.T) {
	ctx := context.Background()
	l := &countingLog{Log: openLog(t)}
	j := registry.NewMemoryJournal()
	r, store, opts, names, entries := preparedAgents(t, l, j, 1)
	require.NoError(t, r.Close(ctx))

	_, _, err := r.Activate(ctx, names[0], entries[0])
	require.ErrorIs(t, err, registry.ErrEntryIndeterminate)
	row, err := j.Get(ctx, names[0])
	require.NoError(t, err, "the entry stays in the journal")
	assert.Equal(t, entries[0], row.Entry)
	assert.Equal(t, int32(0), l.queues.Load())

	next := newRegistry(t, store, opts)
	left, err := next.ResumePending(ctx)
	require.NoError(t, err)
	assert.Empty(t, left)
	assertLogSize(t, l, 1)
}
