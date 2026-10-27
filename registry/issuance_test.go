package registry_test

import (
	"context"
	"encoding/json"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

// issuanceRegistry is logRegistry: a registry with the given log and one
// agent registered under the ed25519-a key.
func issuanceRegistry(t *testing.T, l registry.TransparencyLog) (*registry.Registry, *recordingProvider, registry.Store, *registry.Agent) {
	t.Helper()
	return logRegistry(t, l)
}

// entryLR is the lr member of an entry: the stream it names.
func entryLR(t *testing.T, entry []byte) string {
	t.Helper()
	var envelope struct {
		LR string `json:"lr"`
	}
	require.NoError(t, json.Unmarshal(entry, &envelope))
	return envelope.LR
}

// TestPrepareIssuance: the preparation is an entity-signed ISSUANCE for
// the agent's stream that dnsid-go parses and that wants the operational
// countersignature, kept on the agent; a later call returns the same
// bytes; another state, an unknown name and a registry with no log are
// refused.
func TestPrepareIssuance(t *testing.T) {
	r, _, store, agent := issuanceRegistry(t, openLog(t))
	ctx := context.Background()

	prepared, existing, err := r.PrepareIssuance(ctx, recordFQDN)
	require.NoError(t, err)
	assert.False(t, existing)
	lr := entryLR(t, prepared)
	assert.Equal(t, r.Publication(agent).LogRef, lr, "the entry names the record's lr")
	ref, err := c2sptlog.ParseReference(lr)
	require.NoError(t, err)
	assert.Equal(t, c2sptlog.Reference{Scope: "public", LogPrefix: issuancePrefix, StreamID: agent.StreamID}, ref)

	client, err := c2sptlog.New(lr)
	require.NoError(t, err)
	event, err := client.ParsePreparedEvent(prepared)
	require.NoError(t, err, "dnsid-go accepts the preparation")
	parsed, err := event.Event()
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.LogEventIssuance, parsed.Type)
	assert.Equal(t, recordFQDN, parsed.Domain)
	assert.Equal(t, "example.test", parsed.GovernanceID)
	assert.True(t, parsed.Timestamp.Equal(t0), "the timestamp is the clock's, to the second")
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), parsed.InitialOperationalThumbprint)
	assert.Equal(t, r.EntityKey().KID(), parsed.InitialEntityThumbprint, "the entity key is the registry's")
	assert.Equal(t, r.EntityKey().KID(), parsed.InitialEntityKid)
	assert.NotEmpty(t, parsed.InitialEntitySignature, "the entity signed")
	assert.Empty(t, parsed.InitialOperationalSignature, "the agent has not")
	assert.Contains(t, event.RequiredSignatures(), c2sptlog.SignerOperationalCountersignature)

	stored, err := store.GetAgent(ctx, recordFQDN)
	require.NoError(t, err)
	require.NotNil(t, stored.Issuance)
	assert.Equal(t, registry.IssuancePrepared, stored.Issuance.State)
	assert.Equal(t, prepared, stored.Issuance.Prepared)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, stored.State, "preparing moves nothing")

	t.Run("replay", func(t *testing.T) {
		again, existing, err := r.PrepareIssuance(ctx, "Abababababababab.Agents.Example.Test.")
		require.NoError(t, err)
		assert.True(t, existing)
		assert.Equal(t, prepared, again)
	})
	t.Run("unknown agent", func(t *testing.T) {
		_, _, err := r.PrepareIssuance(ctx, "nobody.agents.example.test")
		assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	})
	t.Run("not a name", func(t *testing.T) {
		_, _, err := r.PrepareIssuance(ctx, "not a name")
		assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	})
	t.Run("an active agent with no preparation", func(t *testing.T) {
		r, _, store, _ := issuanceRegistry(t, openLog(t))
		putInState(t, store, dnsidlog.AgentStateActive)
		_, _, err := r.PrepareIssuance(ctx, recordFQDN)
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateActive, refused.From)
	})
	t.Run("no log", func(t *testing.T) {
		r, _, _, _ := issuanceRegistry(t, nil)
		_, _, err := r.PrepareIssuance(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrNoTransparencyLog)
	})
}

// putInState moves the registered agent to state in the store directly,
// past the registry.
func putInState(t *testing.T, store registry.Store, state dnsidlog.AgentState) {
	t.Helper()
	agent, err := store.GetAgent(context.Background(), recordFQDN)
	require.NoError(t, err)
	agent.State = state
	require.NoError(t, store.UpdateAgent(context.Background(), agent))
}

// TestPrepareAssignsStream: an agent from before streams gets one when
// its entry is prepared, and its record follows.
func TestPrepareAssignsStream(t *testing.T) {
	r, _, store, agent := issuanceRegistry(t, openLog(t))
	agent.StreamID = ""
	require.NoError(t, store.UpdateAgent(context.Background(), agent))
	prepared, _, err := r.PrepareIssuance(context.Background(), recordFQDN)
	require.NoError(t, err)
	stored, err := store.GetAgent(context.Background(), recordFQDN)
	require.NoError(t, err)
	assert.NotEmpty(t, stored.StreamID)
	assert.Equal(t, entryLR(t, prepared), r.Publication(stored).LogRef)
}

// TestCreateRefusesEntityKey: an agent cannot register the registry's
// entity key as its operational key, since no ISSUANCE entry can name
// one key twice.
func TestCreateRefusesEntityKey(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", Signer: fixtureSigner(t)})
	key, err := registry.ParseOperationalKey(testkeys.JWK(t, "ed25519-a"))
	require.NoError(t, err)
	_, err = r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrInvalidOperationalKey)
	assert.ErrorContains(t, err, "entity key")
}
