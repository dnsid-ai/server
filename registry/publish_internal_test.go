package registry

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeStore is a Store over a map for the transition tests, which cannot
// open the sqlite store from inside the package. A transaction works on
// a copy and replaces the map when it commits.
type fakeStore struct {
	agents map[string]*Agent
	events []*Event
}

func copyAgent(a *Agent) *Agent {
	c := *a
	return &c
}

func (s *fakeStore) CreateAgent(_ context.Context, a *Agent) error {
	if _, ok := s.agents[a.FQDN]; ok {
		return ErrAgentExists
	}
	s.agents[a.FQDN] = copyAgent(a)
	return nil
}

func (s *fakeStore) GetAgent(_ context.Context, fqdn string) (*Agent, error) {
	a, ok := s.agents[fqdn]
	if !ok {
		return nil, ErrAgentNotFound
	}
	return copyAgent(a), nil
}

func (s *fakeStore) UpdateAgent(_ context.Context, a *Agent) error {
	if _, ok := s.agents[a.FQDN]; !ok {
		return ErrAgentNotFound
	}
	s.agents[a.FQDN] = copyAgent(a)
	return nil
}

func (s *fakeStore) ListAgents(context.Context) ([]*Agent, error) { return nil, nil }

func (s *fakeStore) AppendEvent(_ context.Context, e *Event) error {
	if _, ok := s.agents[e.FQDN]; !ok {
		return ErrAgentNotFound
	}
	c := *e
	c.Sequence = int64(len(s.events) + 1)
	s.events = append(s.events, &c)
	e.Sequence = c.Sequence
	return nil
}

func (s *fakeStore) ListEvents(_ context.Context, fqdn string, after int64, limit int) ([]*Event, error) {
	if _, ok := s.agents[fqdn]; !ok {
		return nil, ErrAgentNotFound
	}
	var out []*Event
	for _, e := range s.events {
		if e.FQDN == fqdn && e.Sequence > after && (limit <= 0 || len(out) < limit) {
			c := *e
			out = append(out, &c)
		}
	}
	return out, nil
}

func (s *fakeStore) InTransaction(_ context.Context, fn func(tx Store) error) error {
	tx := &fakeStore{agents: maps.Clone(s.agents), events: slices.Clone(s.events)}
	if err := fn(tx); err != nil {
		return err
	}
	s.agents, s.events = tx.agents, tx.events
	return nil
}

// countingProvider is the memory provider counting its calls and
// refusing every write when refuse is set.
type countingProvider struct {
	*MemoryDNSProvider
	publishes, updates, removes int
	refuse                      error
}

func (p *countingProvider) Publish(ctx context.Context, zone, fqdn string, records []Record) error {
	if p.refuse != nil {
		return p.refuse
	}
	p.publishes++
	return p.MemoryDNSProvider.Publish(ctx, zone, fqdn, records)
}

func (p *countingProvider) Update(ctx context.Context, zone, fqdn string, records []Record) error {
	if p.refuse != nil {
		return p.refuse
	}
	p.updates++
	return p.MemoryDNSProvider.Update(ctx, zone, fqdn, records)
}

func (p *countingProvider) Remove(ctx context.Context, zone, fqdn string) error {
	if p.refuse != nil {
		return p.refuse
	}
	p.removes++
	return p.MemoryDNSProvider.Remove(ctx, zone, fqdn)
}

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 0, time.UTC)

// transitionRegistry is a registry over the fake store and a counting
// provider, with one agent registered as alice.agents.example.test.
func transitionRegistry(t *testing.T) (*Registry, *countingProvider, *fakeStore) {
	t.Helper()
	provider := &countingProvider{MemoryDNSProvider: NewMemoryDNSProvider("agents.example.test")}
	store := &fakeStore{agents: make(map[string]*Agent)}
	r, err := New(store, Options{Zone: "agents.example.test", DNSProvider: provider, Now: func() time.Time { return t0 }})
	require.NoError(t, err)
	key, err := ParseOperationalKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
	require.NoError(t, err)
	_, err = r.Create(context.Background(), CreateRequest{Domain: "alice.agents.example.test", OperationalKey: key})
	require.NoError(t, err)
	require.Equal(t, 1, provider.publishes)
	return r, provider, store
}

// activate is the move step 5.3 makes.
func activate(a *Agent) error { return a.Transition(dnsidlog.AgentStateActive, t0) }

// eventsOf is the agent's events as the fake store holds them.
func eventsOf(t *testing.T, store *fakeStore, fqdn string) []*Event {
	t.Helper()
	events, err := store.ListEvents(context.Background(), fqdn, 0, 0)
	require.NoError(t, err)
	return events
}

// TestTransitionAppendsEvent: the registration leaves one event, a move
// to ACTIVE a second with the ISSUANCE entry type, and a revoke one that
// carries the reason and the REVOCATION type, each inside the move's
// transaction.
func TestTransitionAppendsEvent(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, _, store := transitionRegistry(t)
	events := eventsOf(t, store, fqdn)
	require.Len(t, events, 1, "the registration appended one event")
	assert.Equal(t, dnsidlog.AgentStatePending, events[0].From)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, events[0].To)
	assert.Empty(t, events[0].LogEventType())

	_, err := r.transition(context.Background(), fqdn, activate)
	require.NoError(t, err)
	events = eventsOf(t, store, fqdn)
	require.Len(t, events, 2)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, events[1].From)
	assert.Equal(t, dnsidlog.AgentStateActive, events[1].To)
	assert.WithinDuration(t, t0, events[1].At, 0)
	assert.Empty(t, events[1].RevocationReason)
	assert.Equal(t, dnsidlog.LogEventIssuance, events[1].LogEventType())
	assert.Greater(t, events[1].Sequence, events[0].Sequence)

	later := t0.Add(time.Hour)
	_, err = r.transition(context.Background(), fqdn, func(a *Agent) error { return a.Revoke("keyCompromise", later) })
	require.NoError(t, err)
	events = eventsOf(t, store, fqdn)
	require.Len(t, events, 3)
	assert.Equal(t, dnsidlog.AgentStateActive, events[2].From)
	assert.Equal(t, dnsidlog.AgentStateRevoked, events[2].To)
	assert.WithinDuration(t, later, events[2].At, 0)
	assert.Equal(t, "keyCompromise", events[2].RevocationReason)
	assert.Equal(t, dnsidlog.LogEventRevocation, events[2].LogEventType())
}

// TestTransitionPublishesByState: a move to ACTIVE republishes, a move
// to RETIRED withdraws, and a revoke from PROVISIONING withdraws, each
// with the stored state following.
func TestTransitionPublishesByState(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, provider, store := transitionRegistry(t)
	before := provider.Lookup("_dnsid." + fqdn)

	agent, err := r.transition(context.Background(), "Alice.Agents.Example.Test.", activate)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
	assert.Equal(t, dnsidlog.AgentStateActive, store.agents[fqdn].State)
	assert.Equal(t, 1, provider.updates, "the provider saw an update")
	assert.Equal(t, before, provider.Lookup("_dnsid."+fqdn), "the record does not carry the state, so the value is the same")
	assert.Len(t, provider.Lookup(fqdn), 1)

	agent, err = r.transition(context.Background(), fqdn, func(a *Agent) error { return a.Transition(dnsidlog.AgentStateRetired, t0) })
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
	assert.Equal(t, dnsidlog.AgentStateRetired, store.agents[fqdn].State)
	assert.Equal(t, 1, provider.removes)
	assert.Empty(t, provider.Lookup("_dnsid."+fqdn), "the TXT record is withdrawn")
	assert.Empty(t, provider.Lookup(fqdn), "the address record is withdrawn")

	t.Run("revoked from provisioning", func(t *testing.T) {
		r, provider, store := transitionRegistry(t)
		agent, err := r.transition(context.Background(), fqdn, func(a *Agent) error { return a.Revoke("keyCompromise", t0) })
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, "keyCompromise", store.agents[fqdn].RevocationReason)
		assert.Equal(t, 1, provider.removes)
		assert.Equal(t, 0, provider.updates)
		assert.Empty(t, provider.Lookup("_dnsid."+fqdn))
		assert.Empty(t, provider.Lookup(fqdn))
	})
}

// TestTransitionRefused: a move the table refuses, a name the store does
// not hold and a name that is not one change nothing anywhere.
func TestTransitionRefused(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, provider, store := transitionRegistry(t)

	_, err := r.transition(context.Background(), fqdn, func(a *Agent) error { return a.Transition(dnsidlog.AgentStateRetired, t0) })
	var refused *TransitionError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, store.agents[fqdn].State)

	_, err = r.transition(context.Background(), "nobody.agents.example.test", activate)
	assert.ErrorIs(t, err, ErrAgentNotFound)
	_, err = r.transition(context.Background(), "not a name", activate)
	assert.ErrorIs(t, err, ErrInvalidDomain)

	assert.Equal(t, 0, provider.updates)
	assert.Equal(t, 0, provider.removes)
	assert.Len(t, provider.Lookup("_dnsid."+fqdn), 1)
	assert.Len(t, eventsOf(t, store, fqdn), 1, "a refused move appends nothing")
}

// TestTransitionRollsBackWhenProviderRefuses: the transition and the
// publication land together or not at all, on a republish and on a
// withdrawal alike.
func TestTransitionRollsBackWhenProviderRefuses(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, provider, store := transitionRegistry(t)
	provider.refuse = errors.New("the DNS API is away")

	_, err := r.transition(context.Background(), fqdn, activate)
	require.ErrorIs(t, err, provider.refuse)
	assert.ErrorContains(t, err, "republishing the records of "+fqdn)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, store.agents[fqdn].State, "the store did not move")
	assert.Len(t, eventsOf(t, store, fqdn), 1, "the event rolled back with the state")

	provider.refuse = nil
	_, err = r.transition(context.Background(), fqdn, activate)
	require.NoError(t, err)
	provider.refuse = errors.New("the DNS API is away")
	_, err = r.transition(context.Background(), fqdn, func(a *Agent) error { return a.Transition(dnsidlog.AgentStateRetired, t0) })
	require.ErrorIs(t, err, provider.refuse)
	assert.ErrorContains(t, err, "withdrawing the records of "+fqdn)
	assert.Equal(t, dnsidlog.AgentStateActive, store.agents[fqdn].State, "the store did not move")
	assert.Len(t, provider.Lookup("_dnsid."+fqdn), 1, "the records are still published")
	assert.Len(t, eventsOf(t, store, fqdn), 2, "the registration's and the activation's events, not the retirement's")
}

// TestTransitionBetweenUnpublishedStates: an agent that was never
// published, one stored in PENDING, is revoked without a provider call.
func TestTransitionBetweenUnpublishedStates(t *testing.T) {
	r, provider, store := transitionRegistry(t)
	pending := NewAgent("pending.agents.example.test", t0)
	pending.Zone = "agents.example.test"
	store.agents[pending.FQDN] = pending

	agent, err := r.transition(context.Background(), pending.FQDN, func(a *Agent) error { return a.Revoke("cessationOfOperation", t0) })
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
	assert.Equal(t, 0, provider.removes, "nothing was published, so nothing is withdrawn")
	assert.Equal(t, 0, provider.updates)
}

// TestTransitionAssignsStream: an agent from before streams gets one on
// its next move, so the records it republishes can name it.
func TestTransitionAssignsStream(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, _, store := transitionRegistry(t)
	store.agents[fqdn].StreamID = ""

	agent, err := r.transition(context.Background(), fqdn, activate)
	require.NoError(t, err)
	assert.NotEmpty(t, agent.StreamID)
	assert.Equal(t, agent.StreamID, store.agents[fqdn].StreamID)

	t.Run("a stream is kept", func(t *testing.T) {
		r, _, store := transitionRegistry(t)
		before := store.agents[fqdn].StreamID
		require.NotEmpty(t, before, "create assigns one")
		agent, err := r.transition(context.Background(), fqdn, activate)
		require.NoError(t, err)
		assert.Equal(t, before, agent.StreamID)
	})
}
