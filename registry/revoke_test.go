package registry_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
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
}

func newRevoking(t *testing.T, l registry.TransparencyLog, j registry.Journal) *revoking {
	t.Helper()
	s := &revoking{provider: &recordingProvider{Provider: dnsmemory.New("agents.example.test")}, store: memoryStore(t), sink: &eventLog{}}
	s.r = newRegistry(t, s.store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL,
		DNSProvider: s.provider, TransparencyLog: l, Journal: j, Events: s.sink})
	key, _ := publicJWK(t)
	_, err := s.r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	if l != nil {
		prepared, _, err := s.r.PrepareIssuance(context.Background(), recordFQDN)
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
	logged, err := l.Find(context.Background(), recordFQDN, 0)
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
	assert.Equal(t, registry.ChainHead{Sequence: 1, EventID: found[0].EventID(), StateHash: stored.Head.StateHash, Index: 1}, *stored.Head)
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
	assert.Equal(t, 1, s.provider.removes)
	assertLogSize(t, l, 0)
	_, err = activate(ctx, s.r, recordFQDN, s.entry)
	var refused *registry.TransitionError
	assert.ErrorAs(t, err, &refused)
}

// TestCancel: a PROVISIONING agent is cancelled as a revoke for
// cessationOfOperation with no entry, a second cancel changes nothing,
// and an ACTIVE agent cannot be cancelled.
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
		assertLogSize(t, l, 1)
	})
}

// TestRevokeRefuses: each refusal leaves the agent, the journal and the
// log as they were.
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
		_, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		assert.ErrorIs(t, err, s.provider.refuse)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assert.Len(t, s.sink.types(), 2, "no REVOKED event")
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

// TestRevokeRestoresHead: an ACTIVE agent whose ISSUANCE was accepted
// with no chain head stored gets the head back from the logged entry, so
// a cancel is refused and a revoke chains to it. With no log, or a log
// without the entry, the revoke is refused and nothing changes.
func TestRevokeRestoresHead(t *testing.T) {
	ctx := context.Background()
	headless := func(t *testing.T, l registry.TransparencyLog) (*revoking, *registry.ChainHead) {
		t.Helper()
		s := newRevoking(t, l, nil)
		s.activate(t)
		agent := s.agent(t)
		head := agent.Head
		require.NotNil(t, head)
		agent.Head = nil
		require.NoError(t, s.store.UpdateAgent(ctx, agent))
		return s, head
	}
	t.Run("rebuilt", func(t *testing.T) {
		l := openLog(t)
		s, head := headless(t, l)
		_, _, err := s.r.Cancel(ctx, recordFQDN)
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused, "an issued agent is not cancelled")
		assert.Equal(t, head, s.agent(t).Head, "the head as the ISSUANCE's finish stored it")

		agent, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, uint64(1), agent.Head.Sequence)
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1)
	})
	t.Run("no log", func(t *testing.T) {
		l := openLog(t)
		s, _ := headless(t, l)
		r := newRegistry(t, s.store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: s.provider})
		_, _, err := r.Revoke(ctx, recordFQDN, "keyCompromise")
		assert.ErrorIs(t, err, registry.ErrLogUnavailable)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assert.Nil(t, s.agent(t).Head)
	})
	t.Run("the log lacks the entry", func(t *testing.T) {
		l := openLog(t)
		s, _ := headless(t, l)
		agent := s.agent(t)
		agent.Issuance.EntryHash = strings.Repeat("0", 64)
		require.NoError(t, s.store.UpdateAgent(ctx, agent))
		_, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		assert.ErrorIs(t, err, registry.ErrNoChainHead)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assertLogSize(t, l, 1)
	})
}

// TestRevokeWithoutLog: an issued agent on a registry that has no log
// now is revoked with no entry, and one with a pending entry of either
// type is refused with ErrLogUnavailable, the row kept.
func TestRevokeWithoutLog(t *testing.T) {
	ctx := context.Background()
	withoutLog := func(t *testing.T, s *revoking, j registry.Journal) *registry.Registry {
		t.Helper()
		return newRegistry(t, s.store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: s.provider, Journal: j})
	}
	t.Run("no pending entry", func(t *testing.T) {
		l := openLog(t)
		s := newRevoking(t, l, nil)
		s.activate(t)
		agent, pending, err := withoutLog(t, s, nil).Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assertLogSize(t, l, 1)
	})
	t.Run("pending ISSUANCE", func(t *testing.T) {
		j := registry.NewMemoryJournal()
		s := newRevoking(t, &faultyLog{Log: openLog(t), appendErr: assert.AnError}, j)
		_, err := activate(ctx, s.r, recordFQDN, s.entry)
		require.ErrorIs(t, err, registry.ErrEntryIndeterminate)
		r := withoutLog(t, s, j)
		_, _, err = r.Revoke(ctx, recordFQDN, "keyCompromise")
		assert.ErrorIs(t, err, registry.ErrLogUnavailable)
		_, _, err = r.Cancel(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrLogUnavailable)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, s.agent(t).State)
		_, err = j.Get(ctx, recordFQDN)
		assert.NoError(t, err, "the row stays")
	})
	t.Run("pending REVOCATION", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t)}
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		s.activate(t)
		l.appendErr = assert.AnError
		_, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		require.True(t, pending)
		_, _, err = withoutLog(t, s, j).Revoke(ctx, recordFQDN, "keyCompromise")
		assert.ErrorIs(t, err, registry.ErrLogUnavailable)
		row, err := j.Get(ctx, recordFQDN)
		require.NoError(t, err, "the row stays")
		assert.Equal(t, dnsidlog.LogEventRevocation, row.Type)
		assert.Equal(t, uint64(0), s.agent(t).Head.Sequence, "nothing appended")
	})
}
