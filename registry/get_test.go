package registry_test

import (
	"context"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// TestGet reads an agent back through the lifecycle: with its challenge
// while PROVISIONING, without one after, and under any spelling of its
// name.
func TestGet(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)
	created, issued, err := r.Create(context.Background(), registry.CreateRequest{Domain: "alice.agents.example.test", Name: "Alice", OperationalKey: key})
	require.NoError(t, err)

	agent, challenge, err := r.Get(context.Background(), "Alice.Agents.Example.Test.")
	require.NoError(t, err)
	assert.Equal(t, created.FQDN, agent.FQDN, "the name is normalised before the lookup")
	assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
	assert.Equal(t, "Alice", agent.Name)
	assert.WithinDuration(t, t0, agent.CreatedAt, 0)
	require.NotNil(t, challenge, "a PROVISIONING agent has its challenge")
	assert.Equal(t, issued.Nonce, challenge.Nonce)
	assert.WithinDuration(t, issued.ExpiresAt, challenge.ExpiresAt, 0)

	// Move the agent on by hand, the way step 2.4 will through the registry.
	require.NoError(t, store.ConsumeChallenge(context.Background(), agent.FQDN, challenge.Nonce))
	require.NoError(t, agent.Transition(dnsidlog.AgentStateVerifying, t1))
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t1))
	require.NoError(t, store.UpdateAgent(context.Background(), agent))

	agent, challenge, err = r.Get(context.Background(), "alice.agents.example.test")
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
	assert.Nil(t, challenge, "an agent past PROVISIONING has no challenge")
	assert.WithinDuration(t, t0, agent.CreatedAt, 0, "the creation time does not move with the state")
	assert.WithinDuration(t, t1, agent.LastTransitionAt, 0)
}

func TestGetRefusals(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})

	_, _, err := r.Get(context.Background(), "nobody.agents.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	_, _, err = r.Get(context.Background(), "not a name")
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	_, _, err = r.Get(context.Background(), "")
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = r.Get(ctx, "nobody.agents.example.test")
	assert.ErrorIs(t, err, context.Canceled)
}

// TestGetProvisioningWithoutChallenge covers a PROVISIONING agent whose
// challenge is gone, which Create never produces: Get reports the store's
// error rather than an agent with nothing to answer.
func TestGetProvisioningWithoutChallenge(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)
	agent, challenge, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	require.NoError(t, store.ConsumeChallenge(context.Background(), agent.FQDN, challenge.Nonce))

	_, _, err = r.Get(context.Background(), agent.FQDN)
	assert.ErrorIs(t, err, registry.ErrChallengeNotFound)
}
