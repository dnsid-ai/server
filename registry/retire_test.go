package registry_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

	agent, pending, err := s.r.Retire(ctx, recordFQDN)
	require.NoError(t, err)
	assert.False(t, pending)
	assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
	assert.Empty(t, agent.RevocationReason)
	assert.Equal(t, 1, s.provider.removes, "the records were withdrawn")
	assert.Equal(t, []registry.EventType{registry.EventCreated, registry.EventReady, registry.EventRetired}, s.sink.types())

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
	assert.Equal(t, registry.ChainHead{Sequence: 1, EventID: found[0].EventID(), StateHash: stored.Head.StateHash, Index: 1}, *stored.Head)
	assert.NotEqual(t, issued.StateHash, stored.Head.StateHash, "the state after is RETIRED")

	t.Run("again", func(t *testing.T) {
		again, pending, err := s.r.Retire(ctx, recordFQDN)
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRetired, again.State)
		assert.Equal(t, stored.LastTransitionAt, again.LastTransitionAt)
		assert.Len(t, s.sink.types(), 3, "no event")
		assertLogSize(t, l, 2)
	})
	t.Run("revoke after retire", func(t *testing.T) {
		_, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateRetired, refused.From)
		assertLogSize(t, l, 2)
	})
	t.Run("cancel after retire", func(t *testing.T) {
		_, _, err := s.r.Cancel(ctx, recordFQDN)
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateRetired, refused.From)
		assertLogSize(t, l, 2)
	})
}

// TestRetireRefuses: each refusal leaves the agent, the journal and the
// log as they were.
func TestRetireRefuses(t *testing.T) {
	ctx := context.Background()
	t.Run("provisioning", func(t *testing.T) {
		l := openLog(t)
		s := newRevoking(t, l, nil)
		_, _, err := s.r.Retire(ctx, recordFQDN)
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
		_, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		_, _, err = s.r.Retire(ctx, recordFQDN)
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateRevoked, refused.From)
		assertLogSize(t, l, 2)
	})
	t.Run("invalid name", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		_, _, err := s.r.Retire(ctx, "not a name")
		assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	})
	t.Run("unknown agent", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		_, _, err := s.r.Retire(ctx, "other.agents.example.test")
		assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	})
	t.Run("provider refuses the withdrawal", func(t *testing.T) {
		l := openLog(t)
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		s.activate(t)
		s.provider.refuse = errors.New("provider down")
		_, _, err := s.r.Retire(ctx, recordFQDN)
		assert.ErrorIs(t, err, s.provider.refuse)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assert.Len(t, s.sink.types(), 2, "no RETIRED event")
		_, err = j.Get(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrNoPendingEntry, "no row")
		assertLogSize(t, l, 1)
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
		_, _, err := s.r.Retire(cancelled, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrEntryBusy, "a call whose context ends while it waits")

		ended := make(chan error)
		go func() {
			_, _, err := s.r.Retire(ctx, recordFQDN)
			ended <- err
		}()
		close(l.release)
		require.NoError(t, <-done)
		require.NoError(t, <-ended, "the call waited for the append and went on")
		assert.Equal(t, dnsidlog.AgentStateRetired, s.agent(t).State)
		assertLogSize(t, l, 2)
	})
}

// TestRetireWithoutLog: an issued agent on a registry that has no log
// now is retired with no entry.
func TestRetireWithoutLog(t *testing.T) {
	ctx := context.Background()
	l := openLog(t)
	s := newRevoking(t, l, nil)
	s.activate(t)
	r := newRegistry(t, s.store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: s.provider})
	agent, pending, err := r.Retire(ctx, recordFQDN)
	require.NoError(t, err)
	assert.False(t, pending)
	assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
	assertLogSize(t, l, 1)
}

// TestRetireRestoresHead: an ACTIVE agent with no chain head stored gets
// the head back from the logged ISSUANCE and its RETIREMENT chains to it.
// With no log, or a log without the entry, the retire is refused and
// nothing changes.
func TestRetireRestoresHead(t *testing.T) {
	ctx := context.Background()
	headless := func(t *testing.T, l registry.TransparencyLog) *revoking {
		t.Helper()
		s := newRevoking(t, l, nil)
		s.activate(t)
		agent := s.agent(t)
		require.NotNil(t, agent.Head)
		agent.Head = nil
		require.NoError(t, s.store.UpdateAgent(ctx, agent))
		return s
	}
	t.Run("rebuilt", func(t *testing.T) {
		l := openLog(t)
		s := headless(t, l)
		agent, pending, err := s.r.Retire(ctx, recordFQDN)
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
		assert.Equal(t, uint64(1), agent.Head.Sequence)
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRetirement), 1)
	})
	t.Run("no log", func(t *testing.T) {
		s := headless(t, openLog(t))
		r := newRegistry(t, s.store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: s.provider})
		_, _, err := r.Retire(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrLogUnavailable)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assert.Nil(t, s.agent(t).Head)
	})
	t.Run("the log lacks the entry", func(t *testing.T) {
		l := openLog(t)
		s := headless(t, l)
		agent := s.agent(t)
		agent.Issuance.EntryHash = strings.Repeat("0", 64)
		require.NoError(t, s.store.UpdateAgent(ctx, agent))
		_, _, err := s.r.Retire(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrNoChainHead)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assertLogSize(t, l, 1)
	})
}
