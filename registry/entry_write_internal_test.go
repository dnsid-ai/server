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

package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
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
	l.entries = append(l.entries, bytes.Clone(entry))
	return uint64(len(l.entries) - 1), nil
}
func (l *memoryLog) Size(context.Context) (uint64, error) { return uint64(len(l.entries)), nil }
func (l *memoryLog) Find(_ context.Context, fqdn string, from, limit uint64) ([]LoggedEntry, error) {
	var found []LoggedEntry
	for i := from; i < uint64(len(l.entries)) && (limit == 0 || uint64(len(found)) < limit); i++ {
		if fqdn != "" {
			var named struct {
				FQDN string `json:"fqdn"`
			}
			if json.Unmarshal(l.entries[i], &named) != nil || !strings.EqualFold(named.FQDN, fqdn) {
				continue
			}
		}
		found = append(found, LoggedEntry{Index: i, Entry: l.entries[i]})
	}
	return found, nil
}

func (l *memoryLog) Checkpoint(context.Context) ([]byte, error) { return nil, nil }
func (l *memoryLog) PolicyDocument() []byte                     { return nil }
func (l *memoryLog) Close(context.Context) error                { return nil }

func TestLoggedIssuanceMissingIndex(t *testing.T) {
	r := &Registry{tlog: &memoryLog{}}
	agent := &Agent{FQDN: "alice.agents.example.test", Head: &ChainHead{Index: 0, Sequence: 0}}
	_, err := r.loggedIssuance(t.Context(), agent, []byte(`{}`))
	assert.ErrorIs(t, err, ErrLogUnavailable)
	assert.NotErrorIs(t, err, ErrPreparationMismatch)
}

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
	head, _, err := r.headAfter(a, &PendingEntry{FQDN: fqdn, Type: dnsidlog.LogEventIssuance, Entry: issuance})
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
	issued, _, err := r.headAfter(a, &PendingEntry{FQDN: fqdn, Type: dnsidlog.LogEventIssuance, Entry: issuance})
	require.NoError(t, err)
	revoke := func(at time.Time) []byte {
		event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: fqdn, Timestamp: at.Truncate(time.Second), Reason: "keyCompromise"}
		entry, err := r.signSuccessor(a, issued, event)
		require.NoError(t, err)
		return entry
	}
	logged := &PendingEntry{FQDN: fqdn, Sequence: 1, Type: dnsidlog.LogEventRevocation, Entry: revoke(t0)}
	a.State, a.RevocationReason, a.Head = dnsidlog.AgentStateRevoked, "keyCompromise", &issued
	head, _, err := r.headAfter(a, logged)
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

// TestSubmittedIgnoresAPreviousRegistration: a queue read before a
// re-registration can hold the previous stream's ISSUANCE, which answers
// nothing for the new agent.
func TestSubmittedIgnoresAPreviousRegistration(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, _, store := transitionRegistry(t)
	a := store.agents[fqdn]
	previous := *a
	previous.StreamID = "previousstream"
	entry, err := r.prepareIssuance(t.Context(), &previous, r.now())
	require.NoError(t, err)
	row := &PendingEntry{FQDN: fqdn, Sequence: 0, Type: dnsidlog.LogEventIssuance, Entry: entry}
	_, ok, err := r.submitted(t.Context(), a, []*PendingEntry{row}, entry)
	require.NoError(t, err)
	assert.False(t, ok, "the previous stream's row does not match")
	_, ok, err = r.submitted(t.Context(), a, []*PendingEntry{row}, []byte(`{}`))
	require.NoError(t, err, "nor does it refuse other bytes")
	assert.False(t, ok)
}
