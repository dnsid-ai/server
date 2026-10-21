// Package storetest is the contract every registry.Store must honour. Run
// drives a store through the behaviour registry relies on, so the memory
// store and any other implementation pass one suite.
package storetest

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

var (
	t0 = time.Date(2026, time.October, 14, 12, 0, 0, 0, time.UTC)
	t1 = t0.Add(time.Minute)
)

// Run runs the suite against the stores newStore returns. Each case gets a
// fresh, empty store, so newStore must return one every time.
func Run(t *testing.T, newStore func() registry.Store) {
	t.Helper()
	cases := []struct {
		name string
		run  func(t *testing.T, s registry.Store)
	}{
		{"create then get", testCreateThenGet},
		{"get unknown", testGetUnknown},
		{"create duplicate", testCreateDuplicate},
		{"create copies the agent", testCreateCopies},
		{"get returns a copy", testGetCopies},
		{"update", testUpdate},
		{"update unknown", testUpdateUnknown},
		{"list empty", testListEmpty},
		{"list ordered by FQDN", testListOrdered},
		{"list returns copies", testListCopies},
		{"transaction commits", testTransactionCommits},
		{"transaction rolls back on error", testTransactionRollsBack},
		{"transaction sees its own writes", testTransactionSeesOwnWrites},
		{"transaction rolls back on cancel", testTransactionRollsBackOnCancel},
		{"nested transaction joins", testNestedTransactionJoins},
		{"ended context", testEndedContext},
		{"agent keeps its name, capabilities URL and key", testAgentFields},
		{"agent keeps its creation time", testAgentCreatedAt},
		{"challenge create then get", testChallengeCreateThenGet},
		{"challenge get unknown", testChallengeGetUnknown},
		{"challenge create duplicate", testChallengeCreateDuplicate},
		{"challenge copies", testChallengeCopies},
		{"challenge consume", testChallengeConsume},
		{"challenge consume once", testChallengeConsumeOnce},
		{"challenge consume wrong nonce", testChallengeConsumeWrongNonce},
		{"challenge in transaction", testChallengeInTransaction},
		{"challenge ended context", testChallengeEndedContext},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.run(t, newStore())
		})
	}
}

func agent(fqdn string) *registry.Agent {
	return registry.NewAgent(fqdn, t0)
}

func mustCreate(t *testing.T, s registry.Store, fqdns ...string) {
	t.Helper()
	for _, fqdn := range fqdns {
		require.NoErrorf(t, s.CreateAgent(context.Background(), agent(fqdn)), "CreateAgent(%s)", fqdn)
	}
}

func mustGet(t *testing.T, s registry.Store, fqdn string) *registry.Agent {
	t.Helper()
	a, err := s.GetAgent(context.Background(), fqdn)
	require.NoErrorf(t, err, "GetAgent(%s)", fqdn)
	return a
}

// equal compares agents field by field, with times by Equal so a store that
// drops the monotonic reading or the location still matches.
func equal(a, b *registry.Agent) bool {
	return a.FQDN == b.FQDN &&
		a.CreatedAt.Equal(b.CreatedAt) &&
		a.State == b.State &&
		a.LastTransitionAt.Equal(b.LastTransitionAt) &&
		a.RevocationReason == b.RevocationReason &&
		a.Name == b.Name &&
		a.CapabilitiesURL == b.CapabilitiesURL &&
		a.OperationalKey.Equal(b.OperationalKey)
}

func wantEqual(t *testing.T, got, want *registry.Agent) {
	t.Helper()
	assert.Truef(t, equal(got, want), "agent = %+v, want %+v", got, want)
}

func testCreateThenGet(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	mustCreate(t, s, want.FQDN)
	wantEqual(t, mustGet(t, s, want.FQDN), want)
}

func testGetUnknown(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	for _, fqdn := range []string{"", "b.example.test", "A.example.test"} {
		a, err := s.GetAgent(context.Background(), fqdn)
		assert.ErrorIsf(t, err, registry.ErrAgentNotFound, "GetAgent(%q)", fqdn)
		assert.Nilf(t, a, "GetAgent(%q)", fqdn)
	}
}

func testCreateDuplicate(t *testing.T, s registry.Store) {
	first := agent("a.example.test")
	mustCreate(t, s, first.FQDN)
	second := agent(first.FQDN)
	second.State = dnsidlog.AgentStateActive
	second.LastTransitionAt = t1
	require.ErrorIs(t, s.CreateAgent(context.Background(), second), registry.ErrAgentExists, "CreateAgent again")
	wantEqual(t, mustGet(t, s, first.FQDN), first)
}

func testCreateCopies(t *testing.T, s registry.Store) {
	a := agent("a.example.test")
	mustCreate(t, s, a.FQDN)
	a.State = dnsidlog.AgentStateActive
	a.LastTransitionAt = t1
	wantEqual(t, mustGet(t, s, a.FQDN), agent(a.FQDN))
}

func testGetCopies(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	got := mustGet(t, s, "a.example.test")
	got.State = dnsidlog.AgentStateActive
	got.LastTransitionAt = t1
	wantEqual(t, mustGet(t, s, "a.example.test"), agent("a.example.test"))
}

func testUpdate(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test", "b.example.test")
	want := mustGet(t, s, "a.example.test")
	require.NoError(t, want.Revoke("keyCompromise", t1))
	require.NoError(t, s.UpdateAgent(context.Background(), want))
	wantEqual(t, mustGet(t, s, "a.example.test"), want)
	wantEqual(t, mustGet(t, s, "b.example.test"), agent("b.example.test"))

	// The store copied want on the way in.
	want.State = dnsidlog.AgentStateActive
	got := mustGet(t, s, "a.example.test")
	assert.Equal(t, dnsidlog.AgentStateRevoked, got.State, "State after changing the updated value")
}

func testUpdateUnknown(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	require.ErrorIs(t, s.UpdateAgent(context.Background(), agent("b.example.test")), registry.ErrAgentNotFound, "UpdateAgent(unknown)")
	all, err := s.ListAgents(context.Background())
	require.NoError(t, err)
	assert.Len(t, all, 1, "ListAgents after a refused update")
}

func testListEmpty(t *testing.T, s registry.Store) {
	all, err := s.ListAgents(context.Background())
	require.NoError(t, err)
	assert.Empty(t, all)
}

func testListOrdered(t *testing.T, s registry.Store) {
	mustCreate(t, s, "c.example.test", "a.example.test", "b.example.test")
	all, err := s.ListAgents(context.Background())
	require.NoError(t, err)
	want := []string{"a.example.test", "b.example.test", "c.example.test"}
	require.Len(t, all, len(want))
	for i, fqdn := range want {
		wantEqual(t, all[i], agent(fqdn))
	}
}

func testListCopies(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	all, err := s.ListAgents(context.Background())
	require.NoError(t, err)
	all[0].State = dnsidlog.AgentStateActive
	wantEqual(t, mustGet(t, s, "a.example.test"), agent("a.example.test"))
}

func testTransactionCommits(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	err := s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.CreateAgent(context.Background(), agent("b.example.test")); err != nil {
			return err
		}
		a, err := tx.GetAgent(context.Background(), "a.example.test")
		if err != nil {
			return err
		}
		if err := a.Transition(dnsidlog.AgentStateProvisioning, t1); err != nil {
			return err
		}
		return tx.UpdateAgent(context.Background(), a)
	})
	require.NoError(t, err, "InTransaction")
	wantA := agent("a.example.test")
	wantA.State = dnsidlog.AgentStateProvisioning
	wantA.LastTransitionAt = t1
	wantEqual(t, mustGet(t, s, "a.example.test"), wantA)
	wantEqual(t, mustGet(t, s, "b.example.test"), agent("b.example.test"))
}

func testTransactionRollsBack(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	boom := errors.New("boom")
	err := s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.CreateAgent(context.Background(), agent("b.example.test")); err != nil {
			return err
		}
		a, err := tx.GetAgent(context.Background(), "a.example.test")
		if err != nil {
			return err
		}
		if err := a.Transition(dnsidlog.AgentStateProvisioning, t1); err != nil {
			return err
		}
		if err := tx.UpdateAgent(context.Background(), a); err != nil {
			return err
		}
		return boom
	})
	require.ErrorIs(t, err, boom, "InTransaction should return the error fn returned")
	wantEqual(t, mustGet(t, s, "a.example.test"), agent("a.example.test"))
	_, err = s.GetAgent(context.Background(), "b.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound, "GetAgent(b) after rollback")
}

func testTransactionSeesOwnWrites(t *testing.T, s registry.Store) {
	err := s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.CreateAgent(context.Background(), agent("a.example.test")); err != nil {
			return err
		}
		a, err := tx.GetAgent(context.Background(), "a.example.test")
		if err != nil {
			return err
		}
		wantEqual(t, a, agent("a.example.test"))
		all, err := tx.ListAgents(context.Background())
		if err != nil {
			return err
		}
		assert.Len(t, all, 1, "ListAgents inside the transaction")
		assert.ErrorIs(t, tx.CreateAgent(context.Background(), agent("a.example.test")), registry.ErrAgentExists, "CreateAgent again inside the transaction")
		return nil
	})
	require.NoError(t, err, "InTransaction")
}

func testTransactionRollsBackOnCancel(t *testing.T, s registry.Store) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := s.InTransaction(ctx, func(tx registry.Store) error {
		if err := tx.CreateAgent(ctx, agent("a.example.test")); err != nil {
			return err
		}
		cancel()
		return nil
	})
	require.ErrorIs(t, err, context.Canceled, "InTransaction with the context cancelled before commit")
	_, err = s.GetAgent(context.Background(), "a.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound, "GetAgent after rollback")
}

func testNestedTransactionJoins(t *testing.T, s registry.Store) {
	err := s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.CreateAgent(context.Background(), agent("a.example.test")); err != nil {
			return err
		}
		return tx.InTransaction(context.Background(), func(inner registry.Store) error {
			if _, err := inner.GetAgent(context.Background(), "a.example.test"); err != nil {
				return err
			}
			return inner.CreateAgent(context.Background(), agent("b.example.test"))
		})
	})
	require.NoError(t, err, "InTransaction")
	mustGet(t, s, "a.example.test")
	mustGet(t, s, "b.example.test")

	// An error from the inner fn ends the whole transaction.
	boom := errors.New("boom")
	err = s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.CreateAgent(context.Background(), agent("c.example.test")); err != nil {
			return err
		}
		return tx.InTransaction(context.Background(), func(inner registry.Store) error {
			return boom
		})
	})
	require.ErrorIs(t, err, boom, "InTransaction with a failing inner call should return the inner error")
	_, err = s.GetAgent(context.Background(), "c.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound, "GetAgent(c) after rollback")
}

func testEndedContext(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assert.ErrorIs(t, s.CreateAgent(ctx, agent("b.example.test")), context.Canceled, "CreateAgent")
	_, err := s.GetAgent(ctx, "a.example.test")
	assert.ErrorIs(t, err, context.Canceled, "GetAgent")
	changed := agent("a.example.test")
	changed.State = dnsidlog.AgentStateActive
	assert.ErrorIs(t, s.UpdateAgent(ctx, changed), context.Canceled, "UpdateAgent")
	_, err = s.ListAgents(ctx)
	assert.ErrorIs(t, err, context.Canceled, "ListAgents")
	ran := false
	err = s.InTransaction(ctx, func(tx registry.Store) error {
		ran = true
		return nil
	})
	assert.ErrorIs(t, err, context.Canceled, "InTransaction")
	assert.False(t, ran, "InTransaction ran fn with an ended context")

	// Nothing changed.
	wantEqual(t, mustGet(t, s, "a.example.test"), agent("a.example.test"))
	_, err = s.GetAgent(context.Background(), "b.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound, "GetAgent(b)")
}

// operationalKey is a fresh public Ed25519 key as the registry holds it.
// The store keeps its JSON; it does not read it.
func operationalKey(t *testing.T) registry.OperationalKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	raw := `{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(pub) + `","kid":"k1","alg":"EdDSA","use":"sig"}`
	key, err := registry.ParseOperationalKey(json.RawMessage(raw))
	require.NoError(t, err)
	return key
}

func testAgentFields(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	want.Name = "Alice's agent"
	want.CapabilitiesURL = "https://alice.example.test/capabilities"
	want.OperationalKey = operationalKey(t)
	require.NoError(t, s.CreateAgent(context.Background(), want))
	got := mustGet(t, s, want.FQDN)
	wantEqual(t, got, want)
	assert.Equal(t, "k1", got.OperationalKey.KID(), "the key comes back with its kid")
	assert.Equal(t, want.OperationalKey.Public(), got.OperationalKey.Public())

	// Update replaces every field, the key with a rotated one.
	changed := mustGet(t, s, want.FQDN)
	changed.Name = "renamed"
	changed.CapabilitiesURL = ""
	changed.OperationalKey = operationalKey(t)
	require.False(t, changed.OperationalKey.Equal(want.OperationalKey), "a fresh key differs")
	require.NoError(t, s.UpdateAgent(context.Background(), changed))
	wantEqual(t, mustGet(t, s, want.FQDN), changed)

	// An agent with none of them round-trips too, and lists with the rest.
	mustCreate(t, s, "b.example.test")
	wantEqual(t, mustGet(t, s, "b.example.test"), agent("b.example.test"))
	all, err := s.ListAgents(context.Background())
	require.NoError(t, err)
	require.Len(t, all, 2)
	wantEqual(t, all[0], changed)
}

// testAgentCreatedAt checks that the creation time is its own column: it
// round-trips apart from the transition time and survives an update that
// moves the agent on.
func testAgentCreatedAt(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	want.CreatedAt = t0.Add(-time.Hour)
	require.NoError(t, s.CreateAgent(context.Background(), want))
	wantEqual(t, mustGet(t, s, want.FQDN), want)

	// An update keeps the stored creation time, whatever the caller's
	// copy says.
	moved := mustGet(t, s, want.FQDN)
	require.NoError(t, moved.Transition(dnsidlog.AgentStateProvisioning, t1))
	moved.CreatedAt = t1
	require.NoError(t, s.UpdateAgent(context.Background(), moved))
	got := mustGet(t, s, want.FQDN)
	assert.WithinDuration(t, want.CreatedAt, got.CreatedAt, 0, "CreatedAt after an update that tried to move it")
	assert.WithinDuration(t, t1, got.LastTransitionAt, 0, "LastTransitionAt after a transition")
	moved.CreatedAt = want.CreatedAt
	wantEqual(t, got, moved)
}

func challenge(fqdn string) *registry.Challenge {
	return &registry.Challenge{FQDN: fqdn, Nonce: "nonce-for-" + fqdn, ExpiresAt: t1}
}

func mustCreateChallenge(t *testing.T, s registry.Store, fqdns ...string) {
	t.Helper()
	for _, fqdn := range fqdns {
		require.NoErrorf(t, s.CreateChallenge(context.Background(), challenge(fqdn)), "CreateChallenge(%s)", fqdn)
	}
}

func mustGetChallenge(t *testing.T, s registry.Store, fqdn string) *registry.Challenge {
	t.Helper()
	c, err := s.GetChallenge(context.Background(), fqdn)
	require.NoErrorf(t, err, "GetChallenge(%s)", fqdn)
	return c
}

func wantChallengeEqual(t *testing.T, got, want *registry.Challenge, msgAndArgs ...any) {
	t.Helper()
	if !assert.True(t, got.FQDN == want.FQDN && got.Nonce == want.Nonce && got.ExpiresAt.Equal(want.ExpiresAt), msgAndArgs...) {
		t.Logf("challenge = %+v, want %+v", got, want)
	}
}

func wantNoChallenge(t *testing.T, s registry.Store, fqdn string) {
	t.Helper()
	c, err := s.GetChallenge(context.Background(), fqdn)
	assert.ErrorIsf(t, err, registry.ErrChallengeNotFound, "GetChallenge(%s)", fqdn)
	assert.Nilf(t, c, "GetChallenge(%s)", fqdn)
}

func testChallengeCreateThenGet(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	mustCreateChallenge(t, s, "a.example.test")
	wantChallengeEqual(t, mustGetChallenge(t, s, "a.example.test"), challenge("a.example.test"))
}

func testChallengeGetUnknown(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test", "b.example.test")
	mustCreateChallenge(t, s, "a.example.test")
	for _, fqdn := range []string{"", "b.example.test", "A.example.test", "c.example.test"} {
		wantNoChallenge(t, s, fqdn)
	}
}

func testChallengeCreateDuplicate(t *testing.T, s registry.Store) {
	mustCreateChallenge(t, s, "a.example.test")
	second := challenge("a.example.test")
	second.Nonce = "another"
	require.ErrorIs(t, s.CreateChallenge(context.Background(), second), registry.ErrChallengeExists, "CreateChallenge again")
	wantChallengeEqual(t, mustGetChallenge(t, s, "a.example.test"), challenge("a.example.test"))
}

func testChallengeCopies(t *testing.T, s registry.Store) {
	c := challenge("a.example.test")
	require.NoError(t, s.CreateChallenge(context.Background(), c))
	c.Nonce = "changed"
	got := mustGetChallenge(t, s, "a.example.test")
	wantChallengeEqual(t, got, challenge("a.example.test"))
	got.Nonce = "changed again"
	wantChallengeEqual(t, mustGetChallenge(t, s, "a.example.test"), challenge("a.example.test"))
}

func testChallengeConsume(t *testing.T, s registry.Store) {
	mustCreateChallenge(t, s, "a.example.test", "b.example.test")
	require.NoError(t, s.ConsumeChallenge(context.Background(), "a.example.test", challenge("a.example.test").Nonce))
	wantNoChallenge(t, s, "a.example.test")
	wantChallengeEqual(t, mustGetChallenge(t, s, "b.example.test"), challenge("b.example.test"), "the other agent's challenge is untouched")

	// A consumed agent can be issued a new one.
	mustCreateChallenge(t, s, "a.example.test")
	wantChallengeEqual(t, mustGetChallenge(t, s, "a.example.test"), challenge("a.example.test"))
}

func testChallengeConsumeOnce(t *testing.T, s registry.Store) {
	mustCreateChallenge(t, s, "a.example.test")
	nonce := challenge("a.example.test").Nonce
	require.NoError(t, s.ConsumeChallenge(context.Background(), "a.example.test", nonce))
	assert.ErrorIs(t, s.ConsumeChallenge(context.Background(), "a.example.test", nonce), registry.ErrChallengeNotFound, "ConsumeChallenge twice")
	assert.ErrorIs(t, s.ConsumeChallenge(context.Background(), "b.example.test", nonce), registry.ErrChallengeNotFound, "ConsumeChallenge with no challenge")
}

func testChallengeConsumeWrongNonce(t *testing.T, s registry.Store) {
	mustCreateChallenge(t, s, "a.example.test")
	assert.ErrorIs(t, s.ConsumeChallenge(context.Background(), "a.example.test", "another"), registry.ErrChallengeNotFound, "ConsumeChallenge with another nonce")
	assert.ErrorIs(t, s.ConsumeChallenge(context.Background(), "a.example.test", ""), registry.ErrChallengeNotFound, "ConsumeChallenge with an empty nonce")
	wantChallengeEqual(t, mustGetChallenge(t, s, "a.example.test"), challenge("a.example.test"))
}

func testChallengeInTransaction(t *testing.T, s registry.Store) {
	// The registry's create path: agent and challenge land together.
	err := s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.CreateAgent(context.Background(), agent("a.example.test")); err != nil {
			return err
		}
		if err := tx.CreateChallenge(context.Background(), challenge("a.example.test")); err != nil {
			return err
		}
		c, err := tx.GetChallenge(context.Background(), "a.example.test")
		if err != nil {
			return err
		}
		wantChallengeEqual(t, c, challenge("a.example.test"))
		return nil
	})
	require.NoError(t, err, "InTransaction")
	wantChallengeEqual(t, mustGetChallenge(t, s, "a.example.test"), challenge("a.example.test"))

	// And roll back together.
	boom := errors.New("boom")
	err = s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.CreateAgent(context.Background(), agent("b.example.test")); err != nil {
			return err
		}
		if err := tx.CreateChallenge(context.Background(), challenge("b.example.test")); err != nil {
			return err
		}
		if err := tx.ConsumeChallenge(context.Background(), "a.example.test", challenge("a.example.test").Nonce); err != nil {
			return err
		}
		return boom
	})
	require.ErrorIs(t, err, boom)
	wantNoChallenge(t, s, "b.example.test")
	_, err = s.GetAgent(context.Background(), "b.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound, "GetAgent(b) after rollback")
	wantChallengeEqual(t, mustGetChallenge(t, s, "a.example.test"), challenge("a.example.test"), "the consume rolled back")
}

func testChallengeEndedContext(t *testing.T, s registry.Store) {
	mustCreateChallenge(t, s, "a.example.test")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, s.CreateChallenge(ctx, challenge("b.example.test")), context.Canceled, "CreateChallenge")
	_, err := s.GetChallenge(ctx, "a.example.test")
	assert.ErrorIs(t, err, context.Canceled, "GetChallenge")
	assert.ErrorIs(t, s.ConsumeChallenge(ctx, "a.example.test", challenge("a.example.test").Nonce), context.Canceled, "ConsumeChallenge")

	// Nothing changed.
	wantChallengeEqual(t, mustGetChallenge(t, s, "a.example.test"), challenge("a.example.test"))
	wantNoChallenge(t, s, "b.example.test")
}
