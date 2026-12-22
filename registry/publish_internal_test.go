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
	"context"
	"crypto/ed25519"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/server/testkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeStore is a Store over a map for the transition tests, which cannot
// open the sqlite store from inside the package. A transaction works on
// a copy and replaces the map when it commits.
type fakeStore struct {
	agents map[string]*Agent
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

func (s *fakeStore) DeleteAgent(_ context.Context, fqdn, streamID string) error {
	if a, ok := s.agents[fqdn]; !ok || a.StreamID != streamID {
		return ErrAgentNotFound
	}
	delete(s.agents, fqdn)
	return nil
}

func (s *fakeStore) ListAgents(context.Context, ListQuery) ([]*Agent, error) { return nil, nil }

func (s *fakeStore) InTransaction(_ context.Context, fn func(tx Store) error) error {
	tx := &fakeStore{agents: maps.Clone(s.agents)}
	if err := fn(tx); err != nil {
		return err
	}
	s.agents = tx.agents
	return nil
}

// fakeProvider is a DNSProvider over a map for the tests inside the
// package, which cannot import a provider from components. It holds one
// zone and each agent's records by name.
type fakeProvider struct {
	zone   string
	agents map[string][]Record
}

func newFakeProvider(zone string) *fakeProvider {
	return &fakeProvider{zone: zone, agents: make(map[string][]Record)}
}

func (p *fakeProvider) HasZone(_ context.Context, zone string) (bool, error) {
	return zone == p.zone, nil
}

func (p *fakeProvider) Publish(_ context.Context, zone, fqdn string, records []Record) error {
	if zone != p.zone {
		return ErrZoneNotHeld
	}
	p.agents[fqdn] = records
	return nil
}

func (p *fakeProvider) Remove(_ context.Context, zone, fqdn string) error {
	if zone != p.zone {
		return ErrZoneNotHeld
	}
	delete(p.agents, fqdn)
	return nil
}

// Lookup returns the records at the owner name, compared without regard
// to case or a trailing dot, with the signature dnsprovidertest reads.
func (p *fakeProvider) Lookup(ctx context.Context, name string) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []Record
	for _, records := range p.agents {
		for _, r := range records {
			if strings.EqualFold(strings.TrimSuffix(r.Name, "."), strings.TrimSuffix(name, ".")) {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

// fixtureSigner is an EntitySigner over the ed25519-a-private fixture.
type fixtureSigner struct {
	priv ed25519.PrivateKey
	key  PublicJWK
}

func newFixtureSigner(t *testing.T) *fixtureSigner {
	t.Helper()
	priv := testkeys.Private(t, "ed25519-a-private")
	key, err := NewPublicJWK(priv.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	return &fixtureSigner{priv: priv, key: key}
}

func (s *fixtureSigner) PublicJWK() PublicJWK { return s.key }

func (s *fixtureSigner) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, message), nil
}

// countingProvider is the fake provider counting its calls and
// refusing every write when refuse is set.
type countingProvider struct {
	*fakeProvider
	publishes, removes int
	refuse             error
}

func (p *countingProvider) Publish(ctx context.Context, zone, fqdn string, records []Record) error {
	if p.refuse != nil {
		return p.refuse
	}
	p.publishes++
	return p.fakeProvider.Publish(ctx, zone, fqdn, records)
}

func (p *countingProvider) Remove(ctx context.Context, zone, fqdn string) error {
	if p.refuse != nil {
		return p.refuse
	}
	p.removes++
	return p.fakeProvider.Remove(ctx, zone, fqdn)
}

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 0, time.UTC)

// transitionRegistry is a registry over the fake store and a counting
// provider, with one agent registered as alice.agents.example.test.
func transitionRegistry(t *testing.T) (*Registry, *countingProvider, *fakeStore) {
	t.Helper()
	provider := &countingProvider{fakeProvider: newFakeProvider("agents.example.test")}
	store := &fakeStore{agents: make(map[string]*Agent)}
	r, err := New(store, Options{Zone: "agents.example.test", Signer: newFixtureSigner(t), DNSProvider: provider, TransparencyLog: &memoryLog{}, Now: func() time.Time { return t0 }})
	require.NoError(t, err)
	key, err := ParseOperationalKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
	require.NoError(t, err)
	_, err = r.Create(context.Background(), CreateRequest{FQDN: "alice.agents.example.test", OperationalKey: key})
	require.NoError(t, err)
	require.Equal(t, 0, provider.publishes)
	return r, provider, store
}

// activate is the move step 5.3 makes.
func activate(a *Agent) error { return a.Transition(dnsidlog.AgentStateActive, t0) }

// TestTransitionTouchesNoDNS: a move to ACTIVE, to RETIRED and a revoke
// from PROVISIONING each store the state and make no provider call.
func TestTransitionTouchesNoDNS(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, provider, store := transitionRegistry(t)

	agent, err := r.transition(context.Background(), "Alice.Agents.Example.Test.", activate)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
	assert.Equal(t, dnsidlog.AgentStateActive, store.agents[fqdn].State)
	agent, err = r.transition(context.Background(), fqdn, func(a *Agent) error { return a.Transition(dnsidlog.AgentStateRetired, t0) })
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
	assert.Equal(t, dnsidlog.AgentStateRetired, store.agents[fqdn].State)

	r, provider2, store := transitionRegistry(t)
	agent, err = r.transition(context.Background(), fqdn, func(a *Agent) error { return a.Revoke("keyCompromise", t0) })
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
	assert.Equal(t, "keyCompromise", store.agents[fqdn].RevocationReason)

	for _, p := range []*countingProvider{provider, provider2} {
		assert.Equal(t, 0, p.publishes+p.removes, "the provider was not asked")
	}
}

// TestSyncByState: sync publishes the agent's records in PROVISIONING and
// ACTIVE, and withdraws them in every other state, repeating either call
// without harm.
func TestSyncByState(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, provider, store := transitionRegistry(t)
	for _, tc := range []struct {
		state     dnsidlog.AgentState
		published bool
	}{
		{dnsidlog.AgentStateProvisioning, true},
		{dnsidlog.AgentStateProvisioning, true},
		{dnsidlog.AgentStateActive, true},
		{dnsidlog.AgentStateRevoked, false},
		{dnsidlog.AgentStateRevoked, false},
		{dnsidlog.AgentStateRetired, false},
		{dnsidlog.AgentStatePending, false},
		{dnsidlog.AgentStateActive, true},
	} {
		lookup := func(name string) []Record {
			records, err := provider.Lookup(context.Background(), name)
			require.NoError(t, err)
			return records
		}
		agent := copyAgent(store.agents[fqdn])
		agent.State = tc.state
		publishes, removes := provider.publishes, provider.removes
		require.NoError(t, r.sync(context.Background(), agent), tc.state)
		if tc.published {
			assert.Equal(t, publishes+1, provider.publishes, "%s publishes", tc.state)
			assert.Len(t, lookup("_dnsid."+fqdn), 1, tc.state)
			assert.Len(t, lookup(fqdn), 1, tc.state)
		} else {
			assert.Equal(t, removes+1, provider.removes, "%s removes", tc.state)
			assert.Empty(t, lookup("_dnsid."+fqdn), tc.state)
			assert.Empty(t, lookup(fqdn), tc.state)
		}
	}

	provider.refuse = errors.New("the DNS API is away")
	err := r.sync(context.Background(), store.agents[fqdn])
	require.ErrorIs(t, err, provider.refuse)
	assert.ErrorContains(t, err, "publishing the records of "+fqdn)
	revoked := copyAgent(store.agents[fqdn])
	revoked.State = dnsidlog.AgentStateRevoked
	err = r.sync(context.Background(), revoked)
	require.ErrorIs(t, err, provider.refuse)
	assert.ErrorContains(t, err, "withdrawing the records of "+fqdn)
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

	assert.Equal(t, 0, provider.publishes+provider.removes)
}
