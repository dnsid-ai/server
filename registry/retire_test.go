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
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
	"github.com/dnsid-ai/server/registry"
)

// TestRetire: an ACTIVE agent is retired with its records withdrawn and
// one RETIRED event, and the log holds one RETIREMENT entry signed by the
// entity alone, chained to the ISSUANCE, at the time the agent records;
// the head moves to it. A repeat changes nothing, and the agent can no
// longer be revoked or cancelled.
func TestRetire(t *testing.T) {
	ctx := context.Background()
	l := openLog(t)
	s := newRevoking(t, l, nil)
	s.activate(t)
	issued := s.agent(t).Head
	require.NotNil(t, issued)

	answer, err := s.r.Retire(ctx, recordFQDN, "")
	agent, pending := answered(t, s.r, answer)
	require.NoError(t, err)
	assert.False(t, pending)
	assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
	assert.Empty(t, agent.RevocationReason)
	assert.Equal(t, 1, s.provider.removes, "the records were withdrawn")
	assert.Equal(t, []registry.EventType{registry.EventCreated, registry.EventActive, registry.EventRetired}, s.sink.types())

	assertLogSize(t, l, 2)
	found := entriesOf(t, l, dnsidlog.LogEventRetirement)
	require.Len(t, found, 1)
	event, err := found[0].Event()
	require.NoError(t, err)
	assert.Empty(t, event.Reason)
	assert.True(t, event.Timestamp.Equal(agent.LastTransitionAt), "the entry's ts is the retirement time")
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
	assert.Equal(t, registry.ChainHead{Type: dnsidlog.LogEventRetirement, Sequence: 1, EventID: found[0].EventID(), EntryHash: dnsidcrypto.EntryHash(raw), StateHash: stored.Head.StateHash, Index: 1, Timestamp: t0}, *stored.Head)
	assert.NotEqual(t, issued.StateHash, stored.Head.StateHash, "the state after is RETIRED")

	t.Run("again", func(t *testing.T) {
		answer, err := s.r.Retire(ctx, recordFQDN, "")
		again, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRetired, again.State)
		assert.Equal(t, stored.LastTransitionAt, again.LastTransitionAt)
		assert.Len(t, s.sink.types(), 3, "no event")
		assertLogSize(t, l, 2)
	})
	t.Run("revoke after retire", func(t *testing.T) {
		_, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateRetired, refused.From)
		assertLogSize(t, l, 2)
	})
	t.Run("cancel after retire", func(t *testing.T) {
		_, err := s.r.Cancel(ctx, recordFQDN, "")
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateRetired, refused.From)
		assertLogSize(t, l, 2)
	})
}

// TestRetireRefuses: each refusal leaves the agent, the journal and the
// log as they were; a withdrawal DNS refuses is no refusal, and the pass
// withdraws.
func TestRetireRefuses(t *testing.T) {
	ctx := context.Background()
	t.Run("provisioning", func(t *testing.T) {
		l := openLog(t)
		s := newRevoking(t, l, nil)
		_, err := s.r.Retire(ctx, recordFQDN, "")
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, refused.From)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, s.agent(t).State)
		assertLogSize(t, l, 0)
	})
	t.Run("revoked", func(t *testing.T) {
		l := openLog(t)
		s := newRevoking(t, l, nil)
		s.activate(t)
		_, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		require.NoError(t, err)
		_, err = s.r.Retire(ctx, recordFQDN, "")
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateRevoked, refused.From)
		assertLogSize(t, l, 2)
	})
	t.Run("invalid name", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		_, err := s.r.Retire(ctx, "not a name", "")
		assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	})
	t.Run("unknown agent", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		_, err := s.r.Retire(ctx, "other.agents.example.test", "")
		assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	})
	t.Run("provider refuses the withdrawal", func(t *testing.T) {
		l := openLog(t)
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		s.activate(t)
		s.provider.refuse = errors.New("provider down")
		answer, err := s.r.Retire(ctx, recordFQDN, "")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err, "a withdrawal the provider refuses is not an error")
		assert.True(t, pending, "the row waits for DNS")
		assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
		assert.Equal(t, dnsidlog.AgentStateRetired, s.agent(t).State)
		assert.Len(t, s.sink.types(), 3, "the RETIRED event")
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRetirement}, queueTypes(t, j), "the row stays")
		assertLogSize(t, l, 2)
		assert.Equal(t, uint64(1), s.agent(t).Head.Sequence, "the RETIREMENT is in the log")
		assert.Len(t, s.provider.Lookup("_dnsid."+recordFQDN), 1, "the records are still published")

		s.provider.refuse = nil
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left, "the pass withdraws and completes the row")
		assert.Empty(t, s.provider.Lookup("_dnsid."+recordFQDN))
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRetirement), 1)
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
		_, err := s.r.Retire(cancelled, recordFQDN, "")
		assert.ErrorIs(t, err, registry.ErrEntryBusy, "a call whose context ends while it waits")

		ended := make(chan error)
		go func() {
			_, err := s.r.Retire(ctx, recordFQDN, "")
			ended <- err
		}()
		close(l.release)
		require.NoError(t, <-done)
		require.NoError(t, <-ended, "the call waited for the append and went on")
		assert.Equal(t, dnsidlog.AgentStateRetired, s.agent(t).State)
		assertLogSize(t, l, 2)
	})
}

// TestRetireStreamID: a retire naming the agent's own stream retires it;
// one naming an earlier registration's stream is ErrStreamMoved and
// leaves the current agent and the journal as they were.
func TestRetireStreamID(t *testing.T) {
	ctx := context.Background()
	t.Run("the agent's own stream", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		s.activate(t)
		status, err := s.r.Retire(ctx, recordFQDN, s.agent(t).StreamID)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateRetired, status.Agent.State)
	})
	t.Run("an earlier registration's stream", func(t *testing.T) {
		j := registry.NewMemoryJournal()
		s := newRevoking(t, openLog(t), j)
		s.activate(t)
		status, err := s.r.Retire(ctx, recordFQDN, "")
		require.NoError(t, err)
		old := status.Agent.StreamID
		current, entry, err := s.reregister(t)
		require.NoError(t, err)
		_, err = activate(ctx, s.r, recordFQDN, entry)
		require.NoError(t, err)

		_, err = s.r.Retire(ctx, recordFQDN, old)
		require.ErrorIs(t, err, registry.ErrStreamMoved)
		got := s.agent(t)
		assert.Equal(t, current.StreamID, got.StreamID)
		assert.Equal(t, dnsidlog.AgentStateActive, got.State, "the current agent is untouched")
		assert.Empty(t, queueTypes(t, j), "nothing is journaled")
	})
}
