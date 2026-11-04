package registry_test

import (
	"context"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// TestGet reads an agent back through the lifecycle, under any spelling
// of its name.
func TestGet(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)
	created, _, err := r.Create(context.Background(), registry.CreateRequest{Domain: "alice.agents.example.test", Name: "Alice", OperationalKey: key})
	require.NoError(t, err)

	agent, err := r.Get(context.Background(), "Alice.Agents.Example.Test.")
	require.NoError(t, err)
	assert.Equal(t, created.FQDN, agent.FQDN, "the name is normalised before the lookup")
	assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
	assert.Equal(t, "Alice", agent.Name)
	assert.WithinDuration(t, t0, agent.CreatedAt, 0)

	// Move the agent on by hand, as step 5.3's activation will.
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t1))
	require.NoError(t, store.UpdateAgent(context.Background(), agent))

	agent, err = r.Get(context.Background(), "alice.agents.example.test")
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
	assert.WithinDuration(t, t0, agent.CreatedAt, 0, "the creation time does not move with the state")
	assert.WithinDuration(t, t1, agent.LastTransitionAt, 0)
}

func TestGetRefusals(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})

	_, err := r.Get(context.Background(), "nobody.agents.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	_, err = r.Get(context.Background(), "not a name")
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	_, err = r.Get(context.Background(), "")
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.Get(ctx, "nobody.agents.example.test")
	assert.ErrorIs(t, err, context.Canceled)
}
