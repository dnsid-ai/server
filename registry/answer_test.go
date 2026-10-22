package registry_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// sign is the signature over the nonce's bytes by the key provider's
// active key, parsed the way the route parses it.
func sign(t *testing.T, keys *dnsid.LocalKeyProvider, nonce string) registry.Signature {
	t.Helper()
	sig, err := keys.Sign([]byte(nonce))
	require.NoError(t, err)
	parsed, err := registry.ParseSignature(base64.RawURLEncoding.EncodeToString(sig.Signature))
	require.NoError(t, err)
	return parsed
}

// provisioned registers an agent with a fresh key and returns the key
// provider, the agent and its challenge.
func provisioned(t *testing.T, r *registry.Registry, domain string) (*dnsid.LocalKeyProvider, *registry.Agent, *registry.Challenge) {
	t.Helper()
	keys := dnsid.GenerateEd25519KeyProvider()
	raw, err := json.Marshal(keys.JWK())
	require.NoError(t, err)
	key, err := registry.ParseOperationalKey(raw)
	require.NoError(t, err)
	agent, err := r.Create(context.Background(), registry.CreateRequest{Domain: domain, OperationalKey: key})
	require.NoError(t, err)
	return keys, agent, agent.Challenge
}

// wantUnchanged checks the agent is still PROVISIONING with the challenge
// it was issued: a refused answer changed nothing.
func wantUnchanged(t *testing.T, store registry.Store, agent *registry.Agent, challenge *registry.Challenge) {
	t.Helper()
	stored, err := store.GetAgent(context.Background(), agent.FQDN)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, stored.State, "the agent moved")
	assert.WithinDuration(t, agent.LastTransitionAt, stored.LastTransitionAt, 0, "the transition time moved")
	require.NotNil(t, stored.Challenge, "the challenge is gone")
	assert.Equal(t, challenge.Nonce, stored.Challenge.Nonce)
	assert.WithinDuration(t, challenge.ExpiresAt, stored.Challenge.ExpiresAt, 0)
}

// TestAnswerChallenge is the happy path: the agent is ACTIVE at the
// registry's clock, with its creation time unmoved and the challenge kept
// as the answer that was accepted.
func TestAnswerChallenge(t *testing.T) {
	store := memoryStore(t)
	now := t0
	r := newRegistry(t, store, registry.Options{Now: func() time.Time { return now }})
	keys, created, challenge := provisioned(t, r, "alice.agents.example.test")
	now = t1

	agent, err := r.AnswerChallenge(context.Background(), "Alice.Agents.Example.Test.", challenge.Nonce, sign(t, keys, challenge.Nonce))
	require.NoError(t, err)
	assert.Equal(t, created.FQDN, agent.FQDN, "the name is normalised before the lookup")
	assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
	assert.WithinDuration(t, t1, agent.LastTransitionAt, 0)
	assert.WithinDuration(t, t0, agent.CreatedAt, 0, "the creation time does not move")
	require.NotNil(t, agent.Challenge, "the returned agent keeps the challenge")
	assert.Equal(t, challenge.Nonce, agent.Challenge.Nonce)

	stored, err := r.Get(context.Background(), created.FQDN)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, stored.State, "the store holds the agent in ACTIVE")
	assert.WithinDuration(t, t1, stored.LastTransitionAt, 0)
	require.NotNil(t, stored.Challenge, "the challenge is kept as the accepted answer")
	assert.Equal(t, challenge.Nonce, stored.Challenge.Nonce)
	assert.True(t, stored.OperationalKey.Equal(created.OperationalKey), "the key is kept")
}

// TestAnswerChallengeRefusals is every refusal of an answer for an agent
// that is PROVISIONING: each has its own error and none moves the agent
// or touches the challenge. A signature that is not the shape of one
// never reaches here; ParseSignature refuses it (TestParseSignature).
func TestAnswerChallengeRefusals(t *testing.T) {
	store := memoryStore(t)
	now := t0
	r := newRegistry(t, store, registry.Options{Now: func() time.Time { return now }, ChallengeTTL: 2 * time.Minute})
	keys, agent, challenge := provisioned(t, r, "alice.agents.example.test")
	other := dnsid.GenerateEd25519KeyProvider()
	right := sign(t, keys, challenge.Nonce)

	cases := map[string]struct {
		at        time.Time
		nonce     string
		signature registry.Signature
		want      error
	}{
		"wrong nonce":            {t0, "bm90LXRoZS1ub25jZQ", sign(t, keys, "bm90LXRoZS1ub25jZQ"), registry.ErrNonceMismatch},
		"empty nonce":            {t0, "", sign(t, keys, ""), registry.ErrNonceMismatch},
		"nonce differs in case":  {t0, "x" + challenge.Nonce[1:], right, registry.ErrNonceMismatch},
		"expired":                {t0.Add(2 * time.Minute), challenge.Nonce, right, registry.ErrChallengeExpired},
		"long expired":           {t0.Add(time.Hour), challenge.Nonce, right, registry.ErrChallengeExpired},
		"wrong key":              {t0, challenge.Nonce, sign(t, other, challenge.Nonce), registry.ErrInvalidSignature},
		"signature over another": {t0, challenge.Nonce, sign(t, keys, "another"), registry.ErrInvalidSignature},
		"no signature":           {t0, challenge.Nonce, registry.Signature{}, registry.ErrInvalidSignature},
		"wrong nonce and key":    {t0, "bm90LXRoZS1ub25jZQ", sign(t, other, "bm90LXRoZS1ub25jZQ"), registry.ErrNonceMismatch},
		"expired and wrong key":  {t0.Add(time.Hour), challenge.Nonce, sign(t, other, challenge.Nonce), registry.ErrChallengeExpired},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			now = tc.at
			got, err := r.AnswerChallenge(context.Background(), agent.FQDN, tc.nonce, tc.signature)
			assert.ErrorIs(t, err, tc.want)
			assert.Nil(t, got)
			wantUnchanged(t, store, agent, challenge)
		})
	}

	// The refusals left the right answer answerable.
	now = t0.Add(time.Minute)
	_, err := r.AnswerChallenge(context.Background(), agent.FQDN, challenge.Nonce, right)
	require.NoError(t, err)
}

// TestAnswerChallengeWrongState covers an agent that is not PROVISIONING.
// One that has answered already accepts the same answer again and nothing
// else: the replay is idempotent and writes nothing, another nonce, the
// right nonce by another key, and the zero signature are the
// TransitionError, checked before the nonce. A revoked agent refuses even
// the right answer.
func TestAnswerChallengeWrongState(t *testing.T) {
	store := memoryStore(t)
	now := t0
	r := newRegistry(t, store, registry.Options{Now: func() time.Time { return now }})
	keys, agent, challenge := provisioned(t, r, "alice.agents.example.test")
	right := sign(t, keys, challenge.Nonce)
	now = t1
	_, err := r.AnswerChallenge(context.Background(), agent.FQDN, challenge.Nonce, right)
	require.NoError(t, err)

	now = t1.Add(time.Hour)
	replayed, err := r.AnswerChallenge(context.Background(), agent.FQDN, challenge.Nonce, right)
	require.NoError(t, err, "replaying the accepted answer")
	assert.Equal(t, dnsidlog.AgentStateActive, replayed.State)
	assert.WithinDuration(t, t1, replayed.LastTransitionAt, 0, "the replay moved the transition time")

	var refused *registry.TransitionError
	other := dnsid.GenerateEd25519KeyProvider()
	for name, tc := range map[string]struct {
		nonce     string
		signature registry.Signature
	}{
		"another nonce":   {"another", sign(t, keys, "another")},
		"another key":     {challenge.Nonce, sign(t, other, challenge.Nonce)},
		"empty signature": {challenge.Nonce, registry.Signature{}},
	} {
		_, err = r.AnswerChallenge(context.Background(), agent.FQDN, tc.nonce, tc.signature)
		require.ErrorAs(t, err, &refused, name)
		assert.Equal(t, dnsidlog.AgentStateActive, refused.From, name)
		assert.Equal(t, dnsidlog.AgentStateVerifying, refused.To, name)
	}
	stored, err := store.GetAgent(context.Background(), agent.FQDN)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, stored.State)
	assert.WithinDuration(t, t1, stored.LastTransitionAt, 0, "nothing was written after the activation")

	bobKeys, bob, bobChallenge := provisioned(t, r, "bob.agents.example.test")
	require.NoError(t, bob.Revoke("keyCompromise", t1))
	require.NoError(t, store.UpdateAgent(context.Background(), bob))
	_, err = r.AnswerChallenge(context.Background(), bob.FQDN, bobChallenge.Nonce, sign(t, bobKeys, bobChallenge.Nonce))
	require.ErrorAs(t, err, &refused, "a revoked agent refuses its own right answer")
	assert.Equal(t, dnsidlog.AgentStateRevoked, refused.From)
}

func TestAnswerChallengeUnknownAgent(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{})
	var sig registry.Signature
	_, err := r.AnswerChallenge(context.Background(), "nobody.agents.example.test", "nonce", sig)
	assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	_, err = r.AnswerChallenge(context.Background(), "not a name", "nonce", sig)
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	_, err = r.AnswerChallenge(context.Background(), "", "nonce", sig)
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.AnswerChallenge(ctx, "nobody.agents.example.test", "nonce", sig)
	assert.ErrorIs(t, err, context.Canceled)
}

// TestAnswerChallengeProvisioningWithoutChallenge covers the state Create
// never produces, a PROVISIONING agent with no challenge: the registry's
// own error comes back rather than a refusal that blames the caller, and
// the agent stays as it is.
func TestAnswerChallengeProvisioningWithoutChallenge(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	keys, agent, challenge := provisioned(t, r, "alice.agents.example.test")
	broken, err := store.GetAgent(context.Background(), agent.FQDN)
	require.NoError(t, err)
	broken.Challenge = nil
	require.NoError(t, store.UpdateAgent(context.Background(), broken))

	_, err = r.AnswerChallenge(context.Background(), agent.FQDN, challenge.Nonce, sign(t, keys, challenge.Nonce))
	assert.ErrorIs(t, err, registry.ErrNoChallenge)
	stored, err := store.GetAgent(context.Background(), agent.FQDN)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, stored.State)
}

// failingUpdate is a Store whose UpdateAgent fails, inside and outside a
// transaction.
type failingUpdate struct {
	registry.Store
	err error
}

func (f *failingUpdate) UpdateAgent(context.Context, *registry.Agent) error {
	return f.err
}

func (f *failingUpdate) InTransaction(ctx context.Context, fn func(tx registry.Store) error) error {
	return f.Store.InTransaction(ctx, func(tx registry.Store) error {
		return fn(&failingUpdate{Store: tx, err: f.err})
	})
}

// TestAnswerChallengeRollsBack is the transaction check: when the agent
// cannot be written after the signature verified, nothing of the answer
// lands, so the agent is still PROVISIONING with its challenge and can
// answer again once the store recovers.
func TestAnswerChallengeRollsBack(t *testing.T) {
	store := memoryStore(t)
	healthy := newRegistry(t, store, registry.Options{})
	keys, agent, challenge := provisioned(t, healthy, "alice.agents.example.test")

	boom := errors.New("boom")
	failing := newRegistry(t, &failingUpdate{Store: store, err: boom}, registry.Options{})
	got, err := failing.AnswerChallenge(context.Background(), agent.FQDN, challenge.Nonce, sign(t, keys, challenge.Nonce))
	require.ErrorIs(t, err, boom)
	assert.Nil(t, got)
	wantUnchanged(t, store, agent, challenge)

	_, err = healthy.AnswerChallenge(context.Background(), agent.FQDN, challenge.Nonce, sign(t, keys, challenge.Nonce))
	require.NoError(t, err, "the same answer works once the store does")
}
