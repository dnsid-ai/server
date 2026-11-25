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

package registry_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	dnsidcrypto "github.com/dnsid-ai/server/crypto"
	"github.com/dnsid-ai/server/registry"
)

// eventLog keeps every event it is given.
type eventLog struct {
	mu     sync.Mutex
	events []registry.Event
}

func (s *eventLog) Emit(_ context.Context, e registry.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
}

func (s *eventLog) types() []registry.EventType {
	s.mu.Lock()
	defer s.mu.Unlock()
	var types []registry.EventType
	for _, e := range s.events {
		types = append(types, e.Type())
	}
	return types
}

// revoking is a registry over l with one agent registered, a sink for its
// events, and the countersigned ISSUANCE entry to submit.
type revoking struct {
	r        *registry.Registry
	provider *recordingProvider
	store    registry.Store
	sink     *eventLog
	entry    []byte
	// elapsed is how far the registry's clock has moved past t0.
	elapsed atomic.Int64
}

func newRevoking(t *testing.T, l registry.TransparencyLog, j registry.Journal) *revoking {
	t.Helper()
	return newRevokingOn(t, memoryStore(t), l, j)
}

// newRevokingOn is newRevoking over store.
func newRevokingOn(t *testing.T, store registry.Store, l registry.TransparencyLog, j registry.Journal) *revoking {
	t.Helper()
	s := &revoking{provider: &recordingProvider{Provider: dnsmemory.New("agents.example.test")}, store: store, sink: &eventLog{}}
	s.r = newRegistry(t, s.store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL,
		DNSProvider: s.provider, TransparencyLog: l, Journal: j, Events: s.sink,
		Now: func() time.Time { return t0.Add(time.Duration(s.elapsed.Load())) }})
	key, _ := publicJWK(t)
	_, err := s.r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	if l != nil {
		prepared, err := s.r.PreparedIssuance(context.Background(), recordFQDN)
		require.NoError(t, err)
		s.entry = countersign(t, entryLR(t, prepared), prepared, operationalProvider(t))
	}
	return s
}

// activate submits the ISSUANCE entry, moving the agent to ACTIVE.
func (s *revoking) activate(t *testing.T) {
	t.Helper()
	_, err := activate(context.Background(), s.r, recordFQDN, s.entry)
	require.NoError(t, err)
}

func (s *revoking) agent(t *testing.T) *registry.Agent {
	t.Helper()
	a, err := s.store.GetAgent(context.Background(), recordFQDN)
	require.NoError(t, err)
	return a
}

// entriesOf parses every entry of the agent the log holds and returns
// those of type typ.
func entriesOf(t *testing.T, l registry.TransparencyLog, typ dnsidlog.LogEventType) []*c2sptlog.PreparedEvent {
	t.Helper()
	logged, err := l.Find(context.Background(), recordFQDN, 0, 0)
	require.NoError(t, err)
	var found []*c2sptlog.PreparedEvent
	for _, e := range logged {
		var named struct {
			LR string `json:"lr"`
		}
		require.NoError(t, json.Unmarshal(e.Entry, &named))
		client, err := c2sptlog.New(named.LR)
		require.NoError(t, err)
		prepared, err := client.ParsePreparedEvent(e.Entry)
		require.NoError(t, err)
		if event, err := prepared.Event(); err == nil && event.Type == typ {
			found = append(found, prepared)
		}
	}
	return found
}

// TestRevoke: an ACTIVE agent is revoked with its records withdrawn, the
// reason stored and one REVOKED event, and the log holds one REVOCATION
// entry signed by the entity alone, chained to the ISSUANCE, at the time
// the agent records; the head moves to it. The same reason again changes
// nothing, and another is refused.
func TestRevoke(t *testing.T) {
	ctx := context.Background()
	l := openLog(t)
	s := newRevoking(t, l, nil)
	s.activate(t)
	issued := s.agent(t).Head
	require.NotNil(t, issued, "the ISSUANCE finish writes the head")
	assert.Equal(t, uint64(0), issued.Sequence)
	assert.Equal(t, uint64(0), issued.Index)

	agent, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
	require.NoError(t, err)
	assert.False(t, pending)
	assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
	assert.Equal(t, "keyCompromise", agent.RevocationReason)
	assert.Equal(t, 1, s.provider.removes, "the records were withdrawn")
	assert.Equal(t, []registry.EventType{registry.EventCreated, registry.EventReady, registry.EventRevoked}, s.sink.types())

	assertLogSize(t, l, 2)
	found := entriesOf(t, l, dnsidlog.LogEventRevocation)
	require.Len(t, found, 1)
	event, err := found[0].Event()
	require.NoError(t, err)
	assert.Equal(t, "keyCompromise", event.Reason)
	assert.True(t, event.Timestamp.Equal(agent.LastTransitionAt), "the entry's ts is the revocation time")
	assert.Equal(t, []c2sptlog.SignerRole{c2sptlog.SignerEntity}, found[0].RequiredSignatures())
	assert.Equal(t, s.r.EntityKey().KID(), event.InitialEntityKid)
	sig, err := base64.RawURLEncoding.DecodeString(event.InitialEntitySignature)
	require.NoError(t, err)
	assert.True(t, ed25519.Verify(s.r.EntityKey().Public(), found[0].SignedBytes(), sig), "signed by the entity key")
	var chain struct {
		Seq  uint64 `json:"seq"`
		Prev string `json:"prev_event_id"`
		Hash string `json:"prev_state_hash"`
	}
	raw, err := found[0].Bytes()
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &chain))
	assert.Equal(t, uint64(1), chain.Seq)
	assert.Equal(t, issued.EventID, chain.Prev, "chained to the ISSUANCE")
	assert.Equal(t, issued.StateHash, chain.Hash)

	stored := s.agent(t)
	require.NotNil(t, stored.Head)
	assert.Equal(t, registry.ChainHead{Type: dnsidlog.LogEventRevocation, Sequence: 1, EventID: found[0].EventID(), EntryHash: dnsidcrypto.EntryHash(raw), StateHash: stored.Head.StateHash, Index: 1, Timestamp: t0}, *stored.Head)
	assert.NotEqual(t, issued.StateHash, stored.Head.StateHash, "the state after is REVOKED")

	t.Run("the same reason again", func(t *testing.T) {
		again, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, again.State)
		assert.Len(t, s.sink.types(), 3, "no event")
		assertLogSize(t, l, 2)
	})
	t.Run("another reason", func(t *testing.T) {
		_, _, err := s.r.Revoke(ctx, recordFQDN, "cessationOfOperation")
		assert.ErrorIs(t, err, registry.ErrRevokedForAnotherReason)
		assertLogSize(t, l, 2)
	})
	t.Run("cancel of a revoked agent", func(t *testing.T) {
		_, _, err := s.r.Cancel(ctx, recordFQDN)
		var refused *registry.TransitionError
		assert.ErrorAs(t, err, &refused)
	})
}

// TestRevokeBeforeIssuance: a PROVISIONING agent is revoked with no entry
// and no head, and its preparation can no longer activate it.
func TestRevokeBeforeIssuance(t *testing.T) {
	ctx := context.Background()
	l := openLog(t)
	s := newRevoking(t, l, nil)
	agent, pending, err := s.r.Revoke(ctx, recordFQDN, "cessationOfOperation")
	require.NoError(t, err)
	assert.False(t, pending)
	assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
	assert.Nil(t, agent.Head)
	assert.Equal(t, 0, s.provider.publishes+s.provider.removes, "a cancel makes no provider call")
	assertLogSize(t, l, 0)
	_, err = activate(ctx, s.r, recordFQDN, s.entry)
	var refused *registry.TransitionError
	assert.ErrorAs(t, err, &refused)
}

// TestCancel: a PROVISIONING agent is cancelled as a revoke for
// cessationOfOperation with no entry, a second cancel changes nothing,
// and an ACTIVE agent cannot be cancelled. A revoke with no entry is
// stored as a cancel too, and one behind a queued ISSUANCE is not.
func TestCancel(t *testing.T) {
	ctx := context.Background()
	t.Run("provisioning", func(t *testing.T) {
		l := openLog(t)
		s := newRevoking(t, l, nil)
		agent, pending, err := s.r.Cancel(ctx, recordFQDN)
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, registry.ReasonCessationOfOperation, agent.RevocationReason)
		assert.Nil(t, agent.Head)
		assert.True(t, agent.Cancelled)
		assert.True(t, s.agent(t).Cancelled, "the cancel is stored")
		assertLogSize(t, l, 0)

		again, _, err := s.r.Cancel(ctx, recordFQDN)
		require.NoError(t, err)
		assert.Equal(t, agent.LastTransitionAt, again.LastTransitionAt)
		assert.Equal(t, []registry.EventType{registry.EventCreated, registry.EventRevoked}, s.sink.types(), "one REVOKED event")
	})
	t.Run("active", func(t *testing.T) {
		l := openLog(t)
		s := newRevoking(t, l, nil)
		s.activate(t)
		_, _, err := s.r.Cancel(ctx, recordFQDN)
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateActive, refused.From)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assert.False(t, s.agent(t).Cancelled)
		assertLogSize(t, l, 1)
	})
	t.Run("revoke with no entry", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		agent, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		assert.False(t, pending)
		assert.True(t, agent.Cancelled)
		assert.True(t, s.agent(t).Cancelled, "the cancel is stored")
	})
	t.Run("revoke with the ISSUANCE queued", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), lookupErr: context.DeadlineExceeded}
		s := newRevoking(t, l, nil)
		_, err := s.r.Submit(ctx, recordFQDN, s.entry)
		require.NoError(t, err)
		agent, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		assert.True(t, pending, "the log is down, so both entries wait")
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.False(t, agent.Cancelled)
		assert.False(t, s.agent(t).Cancelled)
	})
}

// TestRevokeRefuses: each refusal leaves the agent, the journal and the
// log as they were; a withdrawal DNS refuses is no refusal, and the pass
// withdraws.
func TestRevokeRefuses(t *testing.T) {
	ctx := context.Background()
	t.Run("unknown reason", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		_, _, err := s.r.Revoke(ctx, recordFQDN, "bored")
		assert.ErrorIs(t, err, registry.ErrInvalidRevocationReason)
	})
	t.Run("invalid name", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		_, _, err := s.r.Revoke(ctx, "not a name", "keyCompromise")
		assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	})
	t.Run("unknown agent", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		_, _, err := s.r.Revoke(ctx, "other.agents.example.test", "keyCompromise")
		assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	})
	t.Run("retired", func(t *testing.T) {
		l := openLog(t)
		s := newRevoking(t, l, nil)
		s.activate(t)
		putInState(t, s.store, dnsidlog.AgentStateRetired)
		_, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		var refused *registry.TransitionError
		assert.ErrorAs(t, err, &refused)
		assertLogSize(t, l, 1)
	})
	t.Run("provider refuses the withdrawal", func(t *testing.T) {
		l := openLog(t)
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		s.activate(t)
		s.provider.refuse = errors.New("provider down")
		agent, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err, "a withdrawal the provider refuses is not an error")
		assert.True(t, pending, "the row waits for DNS")
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, dnsidlog.AgentStateRevoked, s.agent(t).State)
		assert.Len(t, s.sink.types(), 3, "the REVOKED event")
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRevocation}, queueTypes(t, j), "the row stays")
		assertLogSize(t, l, 2)
		assert.Equal(t, uint64(1), s.agent(t).Head.Sequence, "the REVOCATION is in the log")
		assert.Len(t, s.provider.Lookup("_dnsid."+recordFQDN), 1, "the records are still published")

		s.provider.refuse = nil
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left, "the pass withdraws and completes the row")
		assert.Empty(t, s.provider.Lookup("_dnsid."+recordFQDN))
		assert.Empty(t, s.provider.Lookup(recordFQDN))
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1)
	})
	t.Run("waits for the ISSUANCE append", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), started: make(chan struct{}), release: make(chan struct{})}
		s := newRevoking(t, l, nil)
		done := make(chan error)
		go func() {
			_, err := activate(ctx, s.r, recordFQDN, s.entry)
			done <- err
		}()
		<-l.started
		l.started = nil
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, _, err := s.r.Revoke(cancelled, recordFQDN, "keyCompromise")
		assert.ErrorIs(t, err, registry.ErrEntryBusy, "a call whose context ends while it waits")

		ended := make(chan error)
		go func() {
			_, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
			ended <- err
		}()
		close(l.release)
		require.NoError(t, <-done)
		require.NoError(t, <-ended, "the call waited for the append and went on")
		assert.Equal(t, dnsidlog.AgentStateRevoked, s.agent(t).State)
		assertLogSize(t, l, 2)
	})
}
