package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memoryLog is a TransparencyLog over a slice.
type memoryLog struct{ entries [][]byte }

func (l *memoryLog) Prefix() string { return "https://agents.example.test/tlog" }
func (l *memoryLog) Scope() string  { return "public" }
func (l *memoryLog) Append(_ context.Context, entry []byte) (uint64, error) {
	for i, existing := range l.entries {
		if bytes.Equal(existing, entry) {
			return uint64(i), nil
		}
	}
	l.entries = append(l.entries, bytes.Clone(entry))
	return uint64(len(l.entries) - 1), nil
}
func (l *memoryLog) ReadEntry(_ context.Context, index uint64) ([]byte, error) {
	if index >= uint64(len(l.entries)) {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(l.entries[index]), nil
}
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

// TestResumeStopsAtContradiction: a REVOCATION queued for a RETIRED agent
// is a move the table refuses, so the walk never appends it, and the row
// stays with the refusal on every run.
func TestResumeStopsAtContradiction(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	ctx := context.Background()
	r, _, store := transitionRegistry(t)
	l := &memoryLog{}
	r.tlog = l
	a := store.agents[fqdn]
	issuance, err := r.prepareIssuance(ctx, a, r.now())
	require.NoError(t, err)
	head, _, err := r.link(a, &PendingEntry{FQDN: fqdn, Type: dnsidlog.LogEventIssuance, Entry: issuance})
	require.NoError(t, err)
	event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: fqdn, Timestamp: t0.Truncate(time.Second), Reason: "keyCompromise"}
	revocation, err := r.signSuccessor(a, head, event)
	require.NoError(t, err)
	a.State, a.Head = dnsidlog.AgentStateRetired, &head
	require.NoError(t, r.journal.Put(ctx, &PendingEntry{FQDN: fqdn, Sequence: 1, Type: dnsidlog.LogEventRevocation, Entry: revocation, MarkedAt: t0}))

	for range 2 {
		_, pending, err := r.resume(ctx, fqdn)
		require.NoError(t, err, "a contradiction is not the request's move failing")
		assert.True(t, pending)
		queue, err := r.journal.Pending(ctx, fqdn)
		require.NoError(t, err)
		require.Len(t, queue, 1, "the row stays")
		assert.Contains(t, queue[0].LastError, "transition RETIRED to REVOKED refused")
	}
	assert.Empty(t, l.entries, "nothing appended")
}

// TestResumeRefusesAnotherEntryAtTheHead: a row at the head's sequence
// whose bytes are not the head's entry is contradicted, not completed.
func TestResumeRefusesAnotherEntryAtTheHead(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	ctx := context.Background()
	r, _, store := transitionRegistry(t)
	l := &memoryLog{}
	r.tlog = l
	a := store.agents[fqdn]
	issuance, err := r.prepareIssuance(ctx, a, r.now())
	require.NoError(t, err)
	issued, _, err := r.link(a, &PendingEntry{FQDN: fqdn, Type: dnsidlog.LogEventIssuance, Entry: issuance})
	require.NoError(t, err)
	revoke := func(at time.Time) []byte {
		event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: fqdn, Timestamp: at.Truncate(time.Second), Reason: "keyCompromise"}
		entry, err := r.signSuccessor(a, issued, event)
		require.NoError(t, err)
		return entry
	}
	logged := &PendingEntry{FQDN: fqdn, Sequence: 1, Type: dnsidlog.LogEventRevocation, Entry: revoke(t0)}
	a.State, a.RevocationReason, a.Head = dnsidlog.AgentStateRevoked, "keyCompromise", &issued
	head, _, err := r.link(a, logged)
	require.NoError(t, err)
	a.Head = &head
	require.NoError(t, r.journal.Put(ctx, &PendingEntry{FQDN: fqdn, Sequence: 1, Type: dnsidlog.LogEventRevocation, Entry: revoke(t0.Add(time.Hour)), MarkedAt: t0}))

	for range 2 {
		_, pending, err := r.resume(ctx, fqdn)
		require.NoError(t, err)
		assert.True(t, pending)
		queue, err := r.journal.Pending(ctx, fqdn)
		require.NoError(t, err)
		require.Len(t, queue, 1, "the row stays")
		assert.Contains(t, queue[0].LastError, "does not follow the head")
	}
	assert.Empty(t, l.entries, "nothing appended")
}
