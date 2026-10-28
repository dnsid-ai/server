package registry

import (
	"context"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The c2sp-tlog log method's Section 20 vectors: the entity and the two
// operational keys, and the complete ISSUANCE and KEY_ROTATION entries.
const (
	vectorEntityX       = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"
	vectorOperational1X = "gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q"
	vectorOperational2X = "ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw"
	vectorIssuance      = `{"ek":{"alg":"EdDSA","crv":"Ed25519","kid":"ae-test-1","kty":"OKP","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"},"fqdn":"agent.example","gi":"example.com","kind":"dnsid.lifecycle","ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-test-1","kty":"OKP","x":"gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q"},"log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","seq":0,"sigs":{"ae":{"kid":"ae-test-1","sig":"4hShQ9kR1AnGUlPjN5A8YmA0Ha9m9u_cQOyC_clx1TgFhzhZg77OWTCuSOpL9LCCxHNaKDIKKjkcoSL7gJbFDw"},"op":{"kid":"op-test-1","sig":"QinVWyGvlnO0z3qdnEQZ-08fVCaL7eclRqpvw-1lM_gGuRmPgUz8-n0ISvbWfUJq8iuSkNh6ZeT_FqWuoUvXCg"}},"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782172800,"type":"ISSUANCE","v":1}`
	vectorKeyRotation   = `{"fqdn":"agent.example","kind":"dnsid.lifecycle","log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","new_ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-test-2","kty":"OKP","x":"ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw"},"new_thumb":"d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY","prev_event_id":"BcEvdCSvAUW3r4YER1-rXMGWMACv6--RGhn-CzPAnjE","prev_state_hash":"YRFvPab3vZRuRdzCYwliPbQ4HmcnXMf9yqSnTUXGM9Q","prev_thumb":"aVBtapLd11SUVKIMGJfPzOEDuN0sXcmzJQNVT-_sKEU","seq":1,"sigs":{"new_op":{"kid":"op-test-2","sig":"hVzw7v7XpXbamQXFlzUQLvdUKISF-VanLoG7BJtw5BwPKMkezJ5UCiCh7lZHDFcLxzhdS_i6JXANobygihsTBg"},"prev_op":{"kid":"op-test-1","sig":"uGD9nJDBclDHeVYWuXl7BMQNbwYXYxFJQzOLwh6tziQ-2_7rJKRNiF4gh1ORG_TDdFOT_UvtacXU5M86XGq8Dw"}},"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782259200,"type":"KEY_ROTATION","v":1}`
)

func vectorThumbprint(t *testing.T, x string) string {
	t.Helper()
	key, err := ParseOperationalKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"` + x + `"}`))
	require.NoError(t, err)
	return key.thumbprint()
}

// TestChainVectors: the thumbprints, the state hashes and the event IDs
// reproduce the KEY_ROTATION and REVOCATION vectors' prev_event_id and
// prev_state_hash from the state and the entry before each.
func TestChainVectors(t *testing.T) {
	entity, op1, op2 := vectorThumbprint(t, vectorEntityX), vectorThumbprint(t, vectorOperational1X), vectorThumbprint(t, vectorOperational2X)
	assert.Equal(t, "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4", entity)
	assert.Equal(t, "aVBtapLd11SUVKIMGJfPzOEDuN0sXcmzJQNVT-_sKEU", op1)
	assert.Equal(t, "d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY", op2)

	assert.Equal(t, "YRFvPab3vZRuRdzCYwliPbQ4HmcnXMf9yqSnTUXGM9Q", stateHash("agent.example", "ACTIVE", entity, op1), "after the ISSUANCE")
	assert.Equal(t, "ookppISqCyyMne2rBNZ5doa2ULLu1zBG74iGCx7UAC8", stateHash("agent.example", "ACTIVE", entity, op2), "after the KEY_ROTATION")

	id, seq, prev, err := entryChain([]byte(vectorIssuance))
	require.NoError(t, err)
	assert.Equal(t, "BcEvdCSvAUW3r4YER1-rXMGWMACv6--RGhn-CzPAnjE", id)
	assert.Equal(t, uint64(0), seq)
	assert.Empty(t, prev)
	id, seq, prev, err = entryChain([]byte(vectorKeyRotation))
	require.NoError(t, err)
	assert.Equal(t, "JHvi5BXFBjjXS1PPQ0SBDT8areqAGJ9i_zAXUIxGgyE", id, "the REVOCATION vector's prev_event_id")
	assert.Equal(t, uint64(1), seq)
	assert.Equal(t, "BcEvdCSvAUW3r4YER1-rXMGWMACv6--RGhn-CzPAnjE", prev)
}

// revokedWithEntry is an agent revoked after its ISSUANCE at index 4,
// with the REVOCATION the registry chained to it.
func revokedWithEntry(t *testing.T) (*Registry, *fakeStore, *PendingEntry) {
	t.Helper()
	const fqdn = "alice.agents.example.test"
	r, _, store := transitionRegistry(t)
	r.tlog = &memoryLog{}
	a := store.agents[fqdn]
	issuance, err := r.prepareIssuance(context.Background(), a)
	require.NoError(t, err)
	id, _, _, err := entryChain(issuance)
	require.NoError(t, err)
	a.State = dnsidlog.AgentStateActive
	a.Head = &ChainHead{EventID: id, StateHash: r.agentStateHash(a), Index: 4}
	entry, err := r.signSuccessor(a, dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: fqdn, Timestamp: t0.Truncate(time.Second), Reason: "keyCompromise"})
	require.NoError(t, err)
	require.NoError(t, a.Revoke("keyCompromise", t0))
	return r, store, &PendingEntry{FQDN: fqdn, Type: dnsidlog.LogEventRevocation, Entry: entry}
}

// TestRevocationProgress: a REVOCATION row is marked while the head is
// its predecessor, finished once the head is the entry, and an orphan
// for an agent that is not REVOKED or has no head.
func TestRevocationProgress(t *testing.T) {
	r, store, e := revokedWithEntry(t)
	a := store.agents[e.FQDN]
	state, _, err := progress(a, e)
	require.NoError(t, err)
	assert.Equal(t, entryMarked, state)

	issued := *a.Head
	require.NoError(t, r.finishMove(e, 5)(a))
	assert.Equal(t, dnsidlog.AgentStateRevoked, a.State, "the finish moves no state")
	assert.Equal(t, uint64(1), a.Head.Sequence)
	assert.Equal(t, uint64(5), a.Head.Index)
	assert.Equal(t, r.agentStateHash(a), a.Head.StateHash)
	assert.NotEqual(t, issued.StateHash, a.Head.StateHash)
	state, index, err := progress(a, e)
	require.NoError(t, err)
	assert.Equal(t, entryFinished, state)
	assert.Equal(t, uint64(5), index)
	assert.Error(t, r.finishMove(e, 5)(a), "a second finish finds the stream moved")

	for name, edit := range map[string]func(*Agent){
		"not revoked": func(a *Agent) { a.State = dnsidlog.AgentStateActive },
		"no head":     func(a *Agent) { a.Head = nil },
		"another head": func(a *Agent) {
			a.Head = &ChainHead{EventID: "other", Sequence: 7}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := *a
			edit(&c)
			state, _, err := progress(&c, e)
			require.NoError(t, err)
			assert.Equal(t, entryOrphan, state)
		})
	}
}
