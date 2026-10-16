// Package storetest is the contract every registry.Store must honour. Run
// drives a store through the behaviour registry relies on, so the memory
// store and any other implementation pass one suite.
package storetest

import (
	"context"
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
		a.State == b.State &&
		a.LastTransitionAt.Equal(b.LastTransitionAt) &&
		a.RevocationReason == b.RevocationReason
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
