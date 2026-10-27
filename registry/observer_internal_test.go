package registry

import (
	"context"
	"errors"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingObserver keeps every event it is told of and returns refuse,
// when set, from each call.
type recordingObserver struct {
	events []Event
	refuse error
}

func (o *recordingObserver) OnTransition(_ context.Context, _ Store, e Event) error {
	o.events = append(o.events, e)
	return o.refuse
}

// observedRegistry is transitionRegistry with an observer, told of the
// registration of alice.agents.example.test.
func observedRegistry(t *testing.T) (*Registry, *countingProvider, *fakeStore, *recordingObserver) {
	t.Helper()
	provider := &countingProvider{MemoryDNSProvider: NewMemoryDNSProvider("agents.example.test")}
	store := &fakeStore{agents: make(map[string]*Agent)}
	observer := &recordingObserver{}
	r, err := New(store, Options{Zone: "agents.example.test", DNSProvider: provider, Observer: observer, Now: func() time.Time { return t0 }})
	require.NoError(t, err)
	key, err := ParseOperationalKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
	require.NoError(t, err)
	_, err = r.Create(context.Background(), CreateRequest{Domain: "alice.agents.example.test", OperationalKey: key})
	require.NoError(t, err)
	return r, provider, store, observer
}

// TestObserverSeesEveryTransition: the registration, a move to ACTIVE
// and a revoke each reach the observer once, with the states, the time,
// the reason and the log entry type.
func TestObserverSeesEveryTransition(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, _, _, observer := observedRegistry(t)
	require.Len(t, observer.events, 1)
	assert.Equal(t, Event{FQDN: fqdn, From: dnsidlog.AgentStatePending, To: dnsidlog.AgentStateProvisioning, At: t0}, observer.events[0])
	assert.Empty(t, observer.events[0].LogEventType())

	_, err := r.transition(context.Background(), fqdn, activate)
	require.NoError(t, err)
	require.Len(t, observer.events, 2)
	assert.Equal(t, Event{FQDN: fqdn, From: dnsidlog.AgentStateProvisioning, To: dnsidlog.AgentStateActive, At: t0}, observer.events[1])
	assert.Equal(t, dnsidlog.LogEventIssuance, observer.events[1].LogEventType())

	later := t0.Add(time.Hour)
	_, err = r.transition(context.Background(), fqdn, func(a *Agent) error { return a.Revoke("keyCompromise", later) })
	require.NoError(t, err)
	require.Len(t, observer.events, 3)
	assert.Equal(t, Event{FQDN: fqdn, From: dnsidlog.AgentStateActive, To: dnsidlog.AgentStateRevoked, At: later, RevocationReason: "keyCompromise"}, observer.events[2])
	assert.Equal(t, dnsidlog.LogEventRevocation, observer.events[2].LogEventType())

	// A move the table refuses and a name the store does not hold never
	// reach the observer.
	_, err = r.transition(context.Background(), fqdn, activate)
	var refused *TransitionError
	require.ErrorAs(t, err, &refused)
	_, err = r.transition(context.Background(), "nobody.agents.example.test", activate)
	require.ErrorIs(t, err, ErrAgentNotFound)
	assert.Len(t, observer.events, 3)
}

// TestObserverRefusalRollsBack: an observer's error rolls the
// transition back before anything is published, at registration and on
// a later move, and comes back as it is.
func TestObserverRefusalRollsBack(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, provider, store, observer := observedRegistry(t)
	observer.refuse = errors.New("the audit log is full")

	_, err := r.transition(context.Background(), fqdn, activate)
	require.ErrorIs(t, err, observer.refuse)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, store.agents[fqdn].State, "the store did not move")
	assert.Equal(t, 0, provider.updates, "nothing was republished")

	key, err := ParseOperationalKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
	require.NoError(t, err)
	_, err = r.Create(context.Background(), CreateRequest{Domain: "bob.agents.example.test", OperationalKey: key})
	require.ErrorIs(t, err, observer.refuse)
	assert.NotContains(t, store.agents, "bob.agents.example.test", "the registration did not happen")
	assert.Equal(t, 1, provider.publishes, "only alice's records were published")
}

// txWritingObserver renames the agent through tx, the way an outbox
// observer writes its row, and then refuses when refuse is set.
type txWritingObserver struct{ refuse error }

func (o txWritingObserver) OnTransition(ctx context.Context, tx Store, e Event) error {
	agent, err := tx.GetAgent(ctx, e.FQDN)
	if err != nil {
		return err
	}
	agent.Name = "seen " + string(e.To)
	if err := tx.UpdateAgent(ctx, agent); err != nil {
		return err
	}
	return o.refuse
}

// TestObserverWritesCommitWithTheTransition: what the observer writes
// through tx lands with the transition, and goes with it when the
// transition rolls back.
func TestObserverWritesCommitWithTheTransition(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, provider, store := transitionRegistry(t)

	r.observer = txWritingObserver{}
	_, err := r.transition(context.Background(), fqdn, activate)
	require.NoError(t, err)
	assert.Equal(t, "seen ACTIVE", store.agents[fqdn].Name)

	r.observer = txWritingObserver{}
	provider.refuse = errors.New("the DNS API is away")
	_, err = r.transition(context.Background(), fqdn, func(a *Agent) error { return a.Transition(dnsidlog.AgentStateRetired, t0) })
	require.ErrorIs(t, err, provider.refuse)
	assert.Equal(t, "seen ACTIVE", store.agents[fqdn].Name, "the observer's write rolled back with the refused publish")
	assert.Equal(t, dnsidlog.AgentStateActive, store.agents[fqdn].State)
}
