package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memoryLog is a TransparencyLog over a slice, for resume's options.
type memoryLog struct{ entries [][]byte }

func (l *memoryLog) Prefix() string { return "https://agents.example.test/tlog" }
func (l *memoryLog) Scope() string  { return "public" }
func (l *memoryLog) Queue(_ context.Context, entry []byte) (uint64, error) {
	l.entries = append(l.entries, bytes.Clone(entry))
	return uint64(len(l.entries) - 1), nil
}
func (l *memoryLog) Await(context.Context, uint64) error  { return nil }
func (l *memoryLog) Size(context.Context) (uint64, error) { return uint64(len(l.entries)), nil }
func (l *memoryLog) Find(_ context.Context, fqdn string, from uint64) ([]LoggedEntry, error) {
	var found []LoggedEntry
	for i := from; i < uint64(len(l.entries)); i++ {
		var named struct {
			FQDN string `json:"fqdn"`
		}
		if json.Unmarshal(l.entries[i], &named) == nil && named.FQDN == fqdn {
			found = append(found, LoggedEntry{Index: i, Entry: l.entries[i]})
		}
	}
	return found, nil
}

func (l *memoryLog) Checkpoint(context.Context) ([]byte, error) { return nil, nil }
func (l *memoryLog) PolicyDocument() []byte                     { return nil }
func (l *memoryLog) Close(context.Context) error                { return nil }

// TestResumeKeepIfAbsent: with keepIfAbsent, as a revoke resumes, an
// entry the log does not hold keeps its row and nothing is appended, and
// one it holds is finished.
func TestResumeKeepIfAbsent(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	ctx := context.Background()
	marked := func(t *testing.T) (*Registry, *memoryLog, *fakeStore, []byte) {
		t.Helper()
		r, _, store := transitionRegistry(t)
		l := &memoryLog{}
		r.tlog = l
		entry, err := r.prepareIssuance(ctx, store.agents[fqdn])
		require.NoError(t, err)
		store.agents[fqdn].Issuance = &Issuance{State: IssuanceSubmitting, EntryHash: hashHex(entry)}
		require.NoError(t, r.journalEntry(ctx, fqdn, dnsidlog.LogEventIssuance, entry, 0))
		return r, l, store, entry
	}

	t.Run("absent", func(t *testing.T) {
		r, l, store, _ := marked(t)
		_, _, err := r.resume(ctx, fqdn, keepIfAbsent)
		assert.ErrorIs(t, err, errEntryAbsent)
		assert.Empty(t, l.entries, "nothing is appended")
		_, err = r.journal.Get(ctx, fqdn)
		assert.NoError(t, err, "the row stays until the revoke moves the agent")
		assert.Equal(t, IssuanceSubmitting, store.agents[fqdn].Issuance.State)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, store.agents[fqdn].State)
	})
	t.Run("in the log", func(t *testing.T) {
		r, l, store, entry := marked(t)
		l.entries = [][]byte{[]byte(`{"fqdn":"alice.agents.example.test","n":0}`), entry}
		index, appended, err := r.resume(ctx, fqdn, keepIfAbsent)
		require.NoError(t, err)
		assert.False(t, appended)
		assert.Equal(t, uint64(1), index)
		assert.Equal(t, dnsidlog.AgentStateActive, store.agents[fqdn].State)
		assert.Equal(t, IssuanceAccepted, store.agents[fqdn].Issuance.State)
	})
	t.Run("a second row is refused", func(t *testing.T) {
		r, _, _, entry := marked(t)
		err := r.journalEntry(ctx, fqdn, dnsidlog.LogEventIssuance, entry, 0)
		assert.ErrorIs(t, err, ErrPendingEntryExists)
	})
}
