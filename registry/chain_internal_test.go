package registry

import (
	"context"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/testkeys"
)

// The c2sp-tlog log method's Section 20 vectors: the complete ISSUANCE
// and KEY_ROTATION entries. Their keys are the logmethod-* test keys.
const (
	vectorIssuance    = `{"ek":{"alg":"EdDSA","crv":"Ed25519","kid":"ae-test-1","kty":"OKP","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"},"fqdn":"agent.example","gi":"example.com","kind":"dnsid.lifecycle","ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-test-1","kty":"OKP","x":"gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q"},"log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","seq":0,"sigs":{"ae":{"kid":"ae-test-1","sig":"4hShQ9kR1AnGUlPjN5A8YmA0Ha9m9u_cQOyC_clx1TgFhzhZg77OWTCuSOpL9LCCxHNaKDIKKjkcoSL7gJbFDw"},"op":{"kid":"op-test-1","sig":"QinVWyGvlnO0z3qdnEQZ-08fVCaL7eclRqpvw-1lM_gGuRmPgUz8-n0ISvbWfUJq8iuSkNh6ZeT_FqWuoUvXCg"}},"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782172800,"type":"ISSUANCE","v":1}`
	vectorKeyRotation = `{"fqdn":"agent.example","kind":"dnsid.lifecycle","log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","new_ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-test-2","kty":"OKP","x":"ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw"},"new_thumb":"d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY","prev_event_id":"BcEvdCSvAUW3r4YER1-rXMGWMACv6--RGhn-CzPAnjE","prev_state_hash":"YRFvPab3vZRuRdzCYwliPbQ4HmcnXMf9yqSnTUXGM9Q","prev_thumb":"aVBtapLd11SUVKIMGJfPzOEDuN0sXcmzJQNVT-_sKEU","seq":1,"sigs":{"new_op":{"kid":"op-test-2","sig":"hVzw7v7XpXbamQXFlzUQLvdUKISF-VanLoG7BJtw5BwPKMkezJ5UCiCh7lZHDFcLxzhdS_i6JXANobygihsTBg"},"prev_op":{"kid":"op-test-1","sig":"uGD9nJDBclDHeVYWuXl7BMQNbwYXYxFJQzOLwh6tziQ-2_7rJKRNiF4gh1ORG_TDdFOT_UvtacXU5M86XGq8Dw"}},"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782259200,"type":"KEY_ROTATION","v":1}`
)

func vectorThumbprint(t *testing.T, name string) string {
	t.Helper()
	key, err := ParseOperationalKey(testkeys.JWK(t, name))
	require.NoError(t, err)
	return key.thumbprint()
}

// TestChainVectors: the thumbprints, the state hashes and the event IDs
// reproduce the KEY_ROTATION and REVOCATION vectors' prev_event_id and
// prev_state_hash from the state and the entry before each.
func TestChainVectors(t *testing.T) {
	entity, op1, op2 := vectorThumbprint(t, "logmethod-entity"), vectorThumbprint(t, "logmethod-operational-1"), vectorThumbprint(t, "logmethod-operational-2")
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

// TestLink: an ISSUANCE's link hashes ACTIVE whatever state the agent is
// in, a REVOCATION chained to it hashes REVOKED and names it as its
// predecessor, and a KEY_ROTATION hashes ACTIVE with its new key.
func TestLink(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, _, store := transitionRegistry(t)
	r.tlog = &memoryLog{}
	a := store.agents[fqdn]
	issuance, err := r.prepareIssuance(context.Background(), a, r.now())
	require.NoError(t, err)
	thumbs := func(state dnsidlog.AgentState) string {
		return stateHash(fqdn, string(state), r.signer.PublicJWK().thumbprint(), a.OperationalKey.thumbprint())
	}

	var issued ChainHead
	for _, state := range []dnsidlog.AgentState{dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateRevoked} {
		a.State = state
		link, prev, err := r.link(a, &PendingEntry{FQDN: fqdn, Type: dnsidlog.LogEventIssuance, Entry: issuance})
		require.NoError(t, err)
		assert.Equal(t, uint64(0), link.Sequence)
		assert.Empty(t, prev)
		assert.Equal(t, thumbs(dnsidlog.AgentStateActive), link.StateHash, "ACTIVE for an agent %s", state)
		issued = link
	}

	event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: fqdn, Timestamp: t0.Truncate(time.Second), Reason: "keyCompromise"}
	revocation, err := r.signSuccessor(a, issued, event)
	require.NoError(t, err)
	link, prev, err := r.link(a, &PendingEntry{FQDN: fqdn, Sequence: 1, Type: dnsidlog.LogEventRevocation, Entry: revocation})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), link.Sequence)
	assert.Equal(t, issued.EventID, prev)
	assert.Equal(t, thumbs(dnsidlog.AgentStateRevoked), link.StateHash)

	newKey, err := ParseOperationalKey(testkeys.JWK(t, "ed25519-c"))
	require.NoError(t, err)
	newJWK, err := jwk.ParseKey(newKey.raw)
	require.NoError(t, err)
	rotation, _, err := r.chainSuccessor(a, issued, dnsidlog.LogEvent{
		Type:                          dnsidlog.LogEventKeyRotation,
		Domain:                        fqdn,
		Timestamp:                     t0.Add(time.Minute).Truncate(time.Second),
		PreviousOperationalThumbprint: a.OperationalKey.thumbprint(),
		NewOperationalThumbprint:      newKey.thumbprint(),
		NewOperationalPublicKey:       newJWK,
	})
	require.NoError(t, err)
	raw, err := rotation.Bytes()
	require.NoError(t, err)
	link, prev, err = r.link(a, &PendingEntry{FQDN: fqdn, Sequence: 1, Type: dnsidlog.LogEventKeyRotation, Entry: raw})
	require.NoError(t, err)
	assert.Equal(t, issued.EventID, prev)
	assert.Equal(t, stateHash(fqdn, string(dnsidlog.AgentStateActive), r.signer.PublicJWK().thumbprint(), newKey.thumbprint()), link.StateHash, "ACTIVE with new_thumb")
	assert.True(t, link.Timestamp.Equal(t0.Add(time.Minute).Truncate(time.Second)), "the entry's ts")

	_, _, err = r.link(a, &PendingEntry{FQDN: fqdn, Type: dnsidlog.LogEventMigration, Entry: revocation})
	assert.ErrorContains(t, err, "no finish for a MIGRATION entry")
}
