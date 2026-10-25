package registry_test

import (
	"context"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// TestEvents pages an agent's history through the registry with after
// and limit, under any spelling of the name. The events past the
// registration are put in the store directly, as later steps'
// transitions will append them.
func TestEvents(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)
	_, err := r.Create(context.Background(), registry.CreateRequest{Domain: "alice.agents.example.test", OperationalKey: key})
	require.NoError(t, err)
	_, err = r.Create(context.Background(), registry.CreateRequest{Domain: "bob.agents.example.test", OperationalKey: key})
	require.NoError(t, err)
	for i, e := range []*registry.Event{
		{FQDN: "alice.agents.example.test", From: dnsidlog.AgentStateProvisioning, To: dnsidlog.AgentStateActive},
		{FQDN: "bob.agents.example.test", From: dnsidlog.AgentStateProvisioning, To: dnsidlog.AgentStateActive},
		{FQDN: "alice.agents.example.test", From: dnsidlog.AgentStateActive, To: dnsidlog.AgentStateRevoked, RevocationReason: "keyCompromise"},
	} {
		e.At = t0.Add(time.Duration(i+1) * time.Minute)
		require.NoError(t, store.AppendEvent(context.Background(), e))
	}

	all, err := r.Events(context.Background(), "Alice.Agents.Example.Test.", 0, 0)
	require.NoError(t, err)
	require.Len(t, all, 3, "the registration and the two appended, none of the other agent's")
	assert.Equal(t, dnsidlog.AgentStatePending, all[0].From)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, all[0].To)
	assert.Equal(t, dnsidlog.AgentStateActive, all[1].To)
	assert.Equal(t, dnsidlog.AgentStateRevoked, all[2].To)
	assert.Equal(t, "keyCompromise", all[2].RevocationReason)
	assert.True(t, all[0].Sequence < all[1].Sequence && all[1].Sequence < all[2].Sequence, "oldest first")

	page, err := r.Events(context.Background(), "alice.agents.example.test", 0, 2)
	require.NoError(t, err)
	require.Len(t, page, 2)
	assert.Equal(t, all[0].Sequence, page[0].Sequence)
	assert.Equal(t, all[1].Sequence, page[1].Sequence)

	rest, err := r.Events(context.Background(), "alice.agents.example.test", page[1].Sequence, 2)
	require.NoError(t, err)
	require.Len(t, rest, 1, "the page after the second event holds the third alone")
	assert.Equal(t, all[2].Sequence, rest[0].Sequence)

	none, err := r.Events(context.Background(), "alice.agents.example.test", rest[0].Sequence, 2)
	require.NoError(t, err)
	assert.Empty(t, none, "nothing after the last")
}

func TestEventsRefusals(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{})
	_, err := r.Events(context.Background(), "nobody.agents.example.test", 0, 0)
	assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	_, err = r.Events(context.Background(), "not a name", 0, 0)
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	_, err = r.Events(context.Background(), "", 0, 0)
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.Events(ctx, "nobody.agents.example.test", 0, 0)
	assert.ErrorIs(t, err, context.Canceled)
}
