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
		if err := s.CreateAgent(context.Background(), agent(fqdn)); err != nil {
			t.Fatalf("CreateAgent(%s): %v", fqdn, err)
		}
	}
}

func mustGet(t *testing.T, s registry.Store, fqdn string) *registry.Agent {
	t.Helper()
	a, err := s.GetAgent(context.Background(), fqdn)
	if err != nil {
		t.Fatalf("GetAgent(%s): %v", fqdn, err)
	}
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
	if !equal(got, want) {
		t.Errorf("agent = %+v, want %+v", got, want)
	}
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
		if !errors.Is(err, registry.ErrAgentNotFound) {
			t.Errorf("GetAgent(%q): %v, want ErrAgentNotFound", fqdn, err)
		}
		if a != nil {
			t.Errorf("GetAgent(%q) = %+v, want nil", fqdn, a)
		}
	}
}

func testCreateDuplicate(t *testing.T, s registry.Store) {
	first := agent("a.example.test")
	mustCreate(t, s, first.FQDN)
	second := agent(first.FQDN)
	second.State = dnsidlog.AgentStateActive
	second.LastTransitionAt = t1
	if err := s.CreateAgent(context.Background(), second); !errors.Is(err, registry.ErrAgentExists) {
		t.Fatalf("CreateAgent again: %v, want ErrAgentExists", err)
	}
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
	if err := want.Revoke("keyCompromise", t1); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := s.UpdateAgent(context.Background(), want); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}
	wantEqual(t, mustGet(t, s, "a.example.test"), want)
	wantEqual(t, mustGet(t, s, "b.example.test"), agent("b.example.test"))

	// The store copied want on the way in.
	want.State = dnsidlog.AgentStateActive
	got := mustGet(t, s, "a.example.test")
	if got.State != dnsidlog.AgentStateRevoked {
		t.Errorf("State = %s after changing the updated value, want REVOKED", got.State)
	}
}

func testUpdateUnknown(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	if err := s.UpdateAgent(context.Background(), agent("b.example.test")); !errors.Is(err, registry.ErrAgentNotFound) {
		t.Fatalf("UpdateAgent(unknown): %v, want ErrAgentNotFound", err)
	}
	all, err := s.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(all) != 1 {
		t.Errorf("ListAgents returned %d agents after a refused update, want 1", len(all))
	}
}

func testListEmpty(t *testing.T, s registry.Store) {
	all, err := s.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(all) != 0 {
		t.Errorf("ListAgents = %+v, want none", all)
	}
}

func testListOrdered(t *testing.T, s registry.Store) {
	mustCreate(t, s, "c.example.test", "a.example.test", "b.example.test")
	all, err := s.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	want := []string{"a.example.test", "b.example.test", "c.example.test"}
	if len(all) != len(want) {
		t.Fatalf("ListAgents returned %d agents, want %d", len(all), len(want))
	}
	for i, fqdn := range want {
		wantEqual(t, all[i], agent(fqdn))
	}
}

func testListCopies(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	all, err := s.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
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
	if err != nil {
		t.Fatalf("InTransaction: %v", err)
	}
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
	if !errors.Is(err, boom) {
		t.Fatalf("InTransaction: %v, want the error fn returned", err)
	}
	wantEqual(t, mustGet(t, s, "a.example.test"), agent("a.example.test"))
	if _, err := s.GetAgent(context.Background(), "b.example.test"); !errors.Is(err, registry.ErrAgentNotFound) {
		t.Errorf("GetAgent(b) after rollback: %v, want ErrAgentNotFound", err)
	}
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
		if len(all) != 1 {
			t.Errorf("ListAgents inside the transaction returned %d agents, want 1", len(all))
		}
		if err := tx.CreateAgent(context.Background(), agent("a.example.test")); !errors.Is(err, registry.ErrAgentExists) {
			t.Errorf("CreateAgent again inside the transaction: %v, want ErrAgentExists", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("InTransaction: %v", err)
	}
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
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("InTransaction with the context cancelled before commit: %v, want context.Canceled", err)
	}
	if _, err := s.GetAgent(context.Background(), "a.example.test"); !errors.Is(err, registry.ErrAgentNotFound) {
		t.Errorf("GetAgent after rollback: %v, want ErrAgentNotFound", err)
	}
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
	if err != nil {
		t.Fatalf("InTransaction: %v", err)
	}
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
	if !errors.Is(err, boom) {
		t.Fatalf("InTransaction with a failing inner call: %v, want the inner error", err)
	}
	if _, err := s.GetAgent(context.Background(), "c.example.test"); !errors.Is(err, registry.ErrAgentNotFound) {
		t.Errorf("GetAgent(c) after rollback: %v, want ErrAgentNotFound", err)
	}
}

func testEndedContext(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := s.CreateAgent(ctx, agent("b.example.test")); !errors.Is(err, context.Canceled) {
		t.Errorf("CreateAgent: %v, want context.Canceled", err)
	}
	if _, err := s.GetAgent(ctx, "a.example.test"); !errors.Is(err, context.Canceled) {
		t.Errorf("GetAgent: %v, want context.Canceled", err)
	}
	changed := agent("a.example.test")
	changed.State = dnsidlog.AgentStateActive
	if err := s.UpdateAgent(ctx, changed); !errors.Is(err, context.Canceled) {
		t.Errorf("UpdateAgent: %v, want context.Canceled", err)
	}
	if _, err := s.ListAgents(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("ListAgents: %v, want context.Canceled", err)
	}
	ran := false
	err := s.InTransaction(ctx, func(tx registry.Store) error {
		ran = true
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("InTransaction: %v, want context.Canceled", err)
	}
	if ran {
		t.Error("InTransaction ran fn with an ended context")
	}

	// Nothing changed.
	wantEqual(t, mustGet(t, s, "a.example.test"), agent("a.example.test"))
	if _, err := s.GetAgent(context.Background(), "b.example.test"); !errors.Is(err, registry.ErrAgentNotFound) {
		t.Errorf("GetAgent(b): %v, want ErrAgentNotFound", err)
	}
}
