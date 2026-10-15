// Package storetest is the contract every registry.Store honours. A store's
// own tests call Run with a function that opens a fresh, empty store, and
// the suite exercises the data methods, the sentinel errors, copy
// semantics and InTransaction against it.
package storetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/dnsid-ai/server/registry"
)

// Run runs the store contract against stores opened by open. Each subtest
// gets its own store; open registers any cleanup it needs with t.
func Run(t *testing.T, open func(t *testing.T) registry.Store) {
	t.Helper()
	tests := []struct {
		name string
		run  func(t *testing.T, s registry.Store)
	}{
		{"create then get", testCreateThenGet},
		{"get unknown is ErrNotFound", testGetUnknown},
		{"create duplicate is ErrAlreadyExists", testCreateDuplicate},
		{"update", testUpdate},
		{"update unknown is ErrNotFound", testUpdateUnknown},
		{"list is ordered by FQDN", testList},
		{"agents are copied in and out", testCopies},
		{"timestamps keep their precision", testTimestamps},
		{"transaction commits", testTxCommit},
		{"transaction rolls back on error", testTxRollback},
		{"transaction reads its own writes", testTxReadsOwnWrites},
		{"transaction keeps the sentinels", testTxSentinels},
		{"transactions are serialised", testTxSerialised},
		{"put then get challenge", testPutThenGetChallenge},
		{"get unknown challenge is ErrNotFound", testGetUnknownChallenge},
		{"put replaces the challenge", testPutReplacesChallenge},
		{"delete challenge", testDeleteChallenge},
		{"delete unknown challenge is ErrNotFound", testDeleteUnknownChallenge},
		{"challenges are copied in and out", testChallengeCopies},
		{"transaction rolls back challenges", testTxRollbackChallenges},
		{"create then get API key by hash", testCreateThenGetAPIKey},
		{"get unknown API key hash is ErrNotFound", testGetUnknownAPIKey},
		{"create API key with a taken ID is ErrAlreadyExists", testCreateAPIKeyDuplicateID},
		{"create API key with a taken hash is ErrAlreadyExists", testCreateAPIKeyDuplicateHash},
		{"list API keys is ordered by creation then ID", testListAPIKeys},
		{"delete API key", testDeleteAPIKey},
		{"delete unknown API key is ErrNotFound", testDeleteUnknownAPIKey},
		{"API keys are copied in and out", testAPIKeyCopies},
		{"transaction rolls back API keys", testTxRollbackAPIKeys},
		{"cancelled context is refused", testCancelled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.run(t, open(t))
		})
	}
}

func testCreateThenGet(t *testing.T, s registry.Store) {
	ctx := t.Context()
	want := newAgent("a.example.test")
	if err := s.CreateAgent(ctx, want); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	got, err := s.Agent(ctx, want.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, got, want)
}

func testGetUnknown(t *testing.T, s registry.Store) {
	_, err := s.Agent(t.Context(), "nobody.example.test")
	if !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("Agent(unknown) = %v, want ErrNotFound", err)
	}
}

func testCreateDuplicate(t *testing.T, s registry.Store) {
	ctx := t.Context()
	first := newAgent("a.example.test")
	mustCreate(t, s, first)
	second := newAgent("a.example.test")
	second.State = registry.StateActive
	if err := s.CreateAgent(ctx, second); !errors.Is(err, registry.ErrAlreadyExists) {
		t.Fatalf("CreateAgent(duplicate) = %v, want ErrAlreadyExists", err)
	}
	got, err := s.Agent(ctx, first.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, got, first)
}

func testUpdate(t *testing.T, s registry.Store) {
	ctx := t.Context()
	a := newAgent("a.example.test")
	mustCreate(t, s, a)
	if err := a.Transition(registry.StateProvisioning, a.CreatedAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	a.OperationalKey = []byte(`{"kty":"OKP","crv":"Ed25519","x":"updated"}`)
	if err := s.UpdateAgent(ctx, a); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}
	got, err := s.Agent(ctx, a.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, got, a)
}

func testUpdateUnknown(t *testing.T, s registry.Store) {
	err := s.UpdateAgent(t.Context(), newAgent("nobody.example.test"))
	if !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("UpdateAgent(unknown) = %v, want ErrNotFound", err)
	}
}

func testList(t *testing.T, s registry.Store) {
	ctx := t.Context()
	got, err := s.ListAgents(ctx)
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ListAgents on an empty store = %d agents", len(got))
	}

	var want []*registry.Agent
	for _, fqdn := range []string{"c.example.test", "a.example.test", "b.example.test"} {
		a := newAgent(fqdn)
		mustCreate(t, s, a)
		want = append(want, a)
	}
	want[0], want[1], want[2] = want[1], want[2], want[0]

	got, err = s.ListAgents(ctx)
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("ListAgents = %d agents, want %d", len(got), len(want))
	}
	for i := range want {
		assertSameAgent(t, got[i], want[i])
	}
}

func testCopies(t *testing.T, s registry.Store) {
	ctx := t.Context()
	a := newAgent("a.example.test")
	mustCreate(t, s, a)
	original := *a
	original.OperationalKey = bytes.Clone(a.OperationalKey)

	// Changing the agent passed to CreateAgent changes nothing stored.
	a.State = registry.StateRevoked
	a.OperationalKey[0] = '?'
	got, err := s.Agent(ctx, original.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, got, &original)

	// Changing a returned agent changes nothing stored either.
	got.State = registry.StateRevoked
	got.OperationalKey[0] = '?'
	again, err := s.Agent(ctx, original.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, again, &original)

	// The same holds for ListAgents.
	list, err := s.ListAgents(ctx)
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	list[0].State = registry.StateRevoked
	again, err = s.Agent(ctx, original.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, again, &original)
}

func testTimestamps(t *testing.T, s registry.Store) {
	ctx := t.Context()
	a := newAgent("a.example.test")
	a.CreatedAt = time.Date(2026, 10, 15, 9, 0, 0, 123456789, time.FixedZone("plus2", 2*60*60))
	a.UpdatedAt = a.CreatedAt.Add(time.Nanosecond)
	a.LastTransitionAt = a.CreatedAt.Add(2 * time.Nanosecond)
	mustCreate(t, s, a)
	got, err := s.Agent(ctx, a.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, got, a)
}

func testTxCommit(t *testing.T, s registry.Store) {
	ctx := t.Context()
	a := newAgent("a.example.test")
	mustCreate(t, s, a)
	b := newAgent("b.example.test")

	err := s.InTransaction(ctx, func(tx registry.Tx) error {
		if err := a.Transition(registry.StateProvisioning, a.CreatedAt.Add(time.Second)); err != nil {
			return err
		}
		if err := tx.UpdateAgent(ctx, a); err != nil {
			return err
		}
		return tx.CreateAgent(ctx, b)
	})
	if err != nil {
		t.Fatalf("InTransaction: %v", err)
	}

	got, err := s.Agent(ctx, a.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, got, a)
	got, err = s.Agent(ctx, b.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, got, b)
}

func testTxRollback(t *testing.T, s registry.Store) {
	ctx := t.Context()
	a := newAgent("a.example.test")
	mustCreate(t, s, a)
	before := *a

	errBoom := errors.New("boom")
	err := s.InTransaction(ctx, func(tx registry.Tx) error {
		if err := a.Transition(registry.StateProvisioning, a.CreatedAt.Add(time.Second)); err != nil {
			return err
		}
		if err := tx.UpdateAgent(ctx, a); err != nil {
			return err
		}
		if err := tx.CreateAgent(ctx, newAgent("b.example.test")); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("InTransaction = %v, want the callback's error", err)
	}

	got, err := s.Agent(ctx, a.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, got, &before)
	if _, err := s.Agent(ctx, "b.example.test"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("Agent(b) after rollback = %v, want ErrNotFound", err)
	}
	list, err := s.ListAgents(ctx)
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("ListAgents after rollback = %d agents, want 1", len(list))
	}
}

func testTxReadsOwnWrites(t *testing.T, s registry.Store) {
	ctx := t.Context()
	a := newAgent("a.example.test")
	err := s.InTransaction(ctx, func(tx registry.Tx) error {
		if err := tx.CreateAgent(ctx, a); err != nil {
			return err
		}
		got, err := tx.Agent(ctx, a.FQDN)
		if err != nil {
			return fmt.Errorf("agent after CreateAgent: %w", err)
		}
		assertSameAgent(t, got, a)

		if err := a.Transition(registry.StateProvisioning, a.CreatedAt.Add(time.Second)); err != nil {
			return err
		}
		if err := tx.UpdateAgent(ctx, a); err != nil {
			return err
		}
		got, err = tx.Agent(ctx, a.FQDN)
		if err != nil {
			return fmt.Errorf("agent after UpdateAgent: %w", err)
		}
		assertSameAgent(t, got, a)

		list, err := tx.ListAgents(ctx)
		if err != nil {
			return err
		}
		if len(list) != 1 {
			return fmt.Errorf("ListAgents inside the transaction = %d agents, want 1", len(list))
		}
		assertSameAgent(t, list[0], a)
		return nil
	})
	if err != nil {
		t.Fatalf("InTransaction: %v", err)
	}
}

func testTxSentinels(t *testing.T, s registry.Store) {
	ctx := t.Context()
	a := newAgent("a.example.test")
	mustCreate(t, s, a)
	err := s.InTransaction(ctx, func(tx registry.Tx) error {
		if _, err := tx.Agent(ctx, "nobody.example.test"); !errors.Is(err, registry.ErrNotFound) {
			t.Errorf("Agent(unknown) = %v, want ErrNotFound", err)
		}
		if err := tx.UpdateAgent(ctx, newAgent("nobody.example.test")); !errors.Is(err, registry.ErrNotFound) {
			t.Errorf("UpdateAgent(unknown) = %v, want ErrNotFound", err)
		}
		if err := tx.CreateAgent(ctx, newAgent(a.FQDN)); !errors.Is(err, registry.ErrAlreadyExists) {
			t.Errorf("CreateAgent(duplicate) = %v, want ErrAlreadyExists", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("InTransaction: %v", err)
	}
}

// testTxSerialised has several transactions each read the agent count and
// create an agent named after it. Only serialised transactions give every
// one a distinct name.
func testTxSerialised(t *testing.T, s registry.Store) {
	ctx := t.Context()
	const n = 8
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			errs <- s.InTransaction(ctx, func(tx registry.Tx) error {
				list, err := tx.ListAgents(ctx)
				if err != nil {
					return err
				}
				return tx.CreateAgent(ctx, newAgent(fmt.Sprintf("agent-%d.example.test", len(list))))
			})
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("InTransaction: %v", err)
		}
	}
	list, err := s.ListAgents(ctx)
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(list) != n {
		t.Fatalf("ListAgents = %d agents, want %d", len(list), n)
	}
}

func testCancelled(t *testing.T, s registry.Store) {
	a := newAgent("a.example.test")
	mustCreate(t, s, a)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	calls := []struct {
		name string
		call func() error
	}{
		{"CreateAgent", func() error { return s.CreateAgent(ctx, newAgent("b.example.test")) }},
		{"Agent", func() error { _, err := s.Agent(ctx, a.FQDN); return err }},
		{"UpdateAgent", func() error { return s.UpdateAgent(ctx, a) }},
		{"ListAgents", func() error { _, err := s.ListAgents(ctx); return err }},
		{"PutChallenge", func() error { return s.PutChallenge(ctx, newChallenge(a.FQDN)) }},
		{"Challenge", func() error { _, err := s.Challenge(ctx, a.FQDN); return err }},
		{"DeleteChallenge", func() error { return s.DeleteChallenge(ctx, a.FQDN) }},
		{"CreateAPIKey", func() error { return s.CreateAPIKey(ctx, newAPIKey("k1")) }},
		{"APIKeyByHash", func() error { _, err := s.APIKeyByHash(ctx, newAPIKey("k1").Hash); return err }},
		{"ListAPIKeys", func() error { _, err := s.ListAPIKeys(ctx); return err }},
		{"DeleteAPIKey", func() error { return s.DeleteAPIKey(ctx, "k1") }},
		{"InTransaction", func() error {
			return s.InTransaction(ctx, func(registry.Tx) error {
				t.Error("InTransaction ran the callback with a cancelled context")
				return nil
			})
		}},
	}
	for _, c := range calls {
		if err := c.call(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s with a cancelled context = %v, want context.Canceled", c.name, err)
		}
	}
	if _, err := s.Agent(t.Context(), "b.example.test"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("CreateAgent with a cancelled context stored the agent")
	}
	if _, err := s.Challenge(t.Context(), a.FQDN); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("PutChallenge with a cancelled context stored the challenge")
	}
	if _, err := s.APIKeyByHash(t.Context(), newAPIKey("k1").Hash); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("CreateAPIKey with a cancelled context stored the key")
	}
}

func testPutThenGetChallenge(t *testing.T, s registry.Store) {
	ctx := t.Context()
	mustCreate(t, s, newAgent("a.example.test"))
	want := newChallenge("a.example.test")
	want.IssuedAt = time.Date(2026, 10, 15, 9, 0, 0, 123456789, time.FixedZone("plus2", 2*60*60))
	want.ExpiresAt = want.IssuedAt.Add(15*time.Minute + time.Nanosecond)
	if err := s.PutChallenge(ctx, want); err != nil {
		t.Fatalf("PutChallenge: %v", err)
	}
	got, err := s.Challenge(ctx, want.FQDN)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	assertSameChallenge(t, got, want)
}

func testGetUnknownChallenge(t *testing.T, s registry.Store) {
	mustCreate(t, s, newAgent("a.example.test"))
	_, err := s.Challenge(t.Context(), "a.example.test")
	if !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("Challenge(agent without one) = %v, want ErrNotFound", err)
	}
}

func testPutReplacesChallenge(t *testing.T, s registry.Store) {
	ctx := t.Context()
	mustCreate(t, s, newAgent("a.example.test"))
	first := newChallenge("a.example.test")
	mustPutChallenge(t, s, first)
	second := newChallenge("a.example.test")
	second.Nonce = "second-nonce"
	second.ExpiresAt = first.ExpiresAt.Add(time.Hour)
	mustPutChallenge(t, s, second)
	got, err := s.Challenge(ctx, "a.example.test")
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	assertSameChallenge(t, got, second)
}

func testDeleteChallenge(t *testing.T, s registry.Store) {
	ctx := t.Context()
	mustCreate(t, s, newAgent("a.example.test"))
	mustCreate(t, s, newAgent("b.example.test"))
	mustPutChallenge(t, s, newChallenge("a.example.test"))
	other := newChallenge("b.example.test")
	mustPutChallenge(t, s, other)
	if err := s.DeleteChallenge(ctx, "a.example.test"); err != nil {
		t.Fatalf("DeleteChallenge: %v", err)
	}
	if _, err := s.Challenge(ctx, "a.example.test"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("Challenge after delete = %v, want ErrNotFound", err)
	}
	if err := s.DeleteChallenge(ctx, "a.example.test"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("second DeleteChallenge = %v, want ErrNotFound", err)
	}
	got, err := s.Challenge(ctx, "b.example.test")
	if err != nil {
		t.Fatalf("Challenge(b) after deleting a: %v", err)
	}
	assertSameChallenge(t, got, other)
	if _, err := s.Agent(ctx, "a.example.test"); err != nil {
		t.Fatalf("Agent after DeleteChallenge: %v, the agent must stay", err)
	}
}

func testDeleteUnknownChallenge(t *testing.T, s registry.Store) {
	err := s.DeleteChallenge(t.Context(), "nobody.example.test")
	if !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("DeleteChallenge(unknown) = %v, want ErrNotFound", err)
	}
}

func testChallengeCopies(t *testing.T, s registry.Store) {
	ctx := t.Context()
	c := newChallenge("a.example.test")
	mustPutChallenge(t, s, c)
	original := *c

	c.Nonce = "changed"
	got, err := s.Challenge(ctx, original.FQDN)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	assertSameChallenge(t, got, &original)

	got.Nonce = "changed again"
	again, err := s.Challenge(ctx, original.FQDN)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	assertSameChallenge(t, again, &original)
}

func testTxRollbackChallenges(t *testing.T, s registry.Store) {
	ctx := t.Context()
	kept := newChallenge("a.example.test")
	mustPutChallenge(t, s, kept)

	errBoom := errors.New("boom")
	err := s.InTransaction(ctx, func(tx registry.Tx) error {
		if err := tx.DeleteChallenge(ctx, kept.FQDN); err != nil {
			return err
		}
		if _, err := tx.Challenge(ctx, kept.FQDN); !errors.Is(err, registry.ErrNotFound) {
			return fmt.Errorf("challenge after DeleteChallenge inside the transaction = %w, want ErrNotFound", err)
		}
		if err := tx.PutChallenge(ctx, newChallenge("b.example.test")); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("InTransaction = %v, want the callback's error", err)
	}
	got, err := s.Challenge(ctx, kept.FQDN)
	if err != nil {
		t.Fatalf("Challenge after rollback: %v, want it kept", err)
	}
	assertSameChallenge(t, got, kept)
	if _, err := s.Challenge(ctx, "b.example.test"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("Challenge(b) after rollback = %v, want ErrNotFound", err)
	}
}

func newChallenge(fqdn string) *registry.Challenge {
	issued := time.Date(2026, 10, 15, 9, 0, 0, 500, time.UTC)
	return &registry.Challenge{
		FQDN:      fqdn,
		Nonce:     "nonce-for-" + fqdn,
		IssuedAt:  issued,
		ExpiresAt: issued.Add(15 * time.Minute),
	}
}

func mustPutChallenge(t *testing.T, s registry.Store, c *registry.Challenge) {
	t.Helper()
	if err := s.PutChallenge(t.Context(), c); err != nil {
		t.Fatalf("PutChallenge(%s): %v", c.FQDN, err)
	}
}

func assertSameChallenge(t *testing.T, got, want *registry.Challenge) {
	t.Helper()
	if got == nil {
		t.Fatal("got a nil challenge")
	}
	if got.FQDN != want.FQDN {
		t.Errorf("FQDN = %q, want %q", got.FQDN, want.FQDN)
	}
	if got.Nonce != want.Nonce {
		t.Errorf("Nonce = %q, want %q", got.Nonce, want.Nonce)
	}
	if !got.IssuedAt.Equal(want.IssuedAt) {
		t.Errorf("IssuedAt = %v, want %v", got.IssuedAt, want.IssuedAt)
	}
	if !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, want.ExpiresAt)
	}
}

func newAgent(fqdn string) *registry.Agent {
	created := time.Date(2026, 10, 15, 9, 0, 0, 500, time.UTC)
	return &registry.Agent{
		FQDN:             fqdn,
		State:            registry.StatePending,
		OperationalKey:   []byte(`{"kty":"OKP","crv":"Ed25519","x":"` + fqdn + `"}`),
		CreatedAt:        created,
		UpdatedAt:        created,
		LastTransitionAt: created,
	}
}

func mustCreate(t *testing.T, s registry.Store, a *registry.Agent) {
	t.Helper()
	if err := s.CreateAgent(t.Context(), a); err != nil {
		t.Fatalf("CreateAgent(%s): %v", a.FQDN, err)
	}
}

// assertSameAgent compares field by field, with time.Equal for the
// timestamps so a store may keep them in any location.
func assertSameAgent(t *testing.T, got, want *registry.Agent) {
	t.Helper()
	if got == nil {
		t.Fatal("got a nil agent")
	}
	if got.FQDN != want.FQDN {
		t.Errorf("FQDN = %q, want %q", got.FQDN, want.FQDN)
	}
	if got.State != want.State {
		t.Errorf("State = %s, want %s", got.State, want.State)
	}
	if !bytes.Equal(got.OperationalKey, want.OperationalKey) {
		t.Errorf("OperationalKey = %q, want %q", got.OperationalKey, want.OperationalKey)
	}
	if got.RevocationReason != want.RevocationReason {
		t.Errorf("RevocationReason = %q, want %q", got.RevocationReason, want.RevocationReason)
	}
	for _, ts := range []struct {
		name      string
		got, want time.Time
	}{
		{"CreatedAt", got.CreatedAt, want.CreatedAt},
		{"UpdatedAt", got.UpdatedAt, want.UpdatedAt},
		{"LastTransitionAt", got.LastTransitionAt, want.LastTransitionAt},
	} {
		if !ts.got.Equal(ts.want) {
			t.Errorf("%s = %v, want %v", ts.name, ts.got, ts.want)
		}
	}
}

func testCreateThenGetAPIKey(t *testing.T, s registry.Store) {
	ctx := t.Context()
	want := newAPIKey("k1")
	want.CreatedAt = time.Date(2026, 10, 15, 9, 0, 0, 123456789, time.FixedZone("plus2", 2*60*60))
	if err := s.CreateAPIKey(ctx, want); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	got, err := s.APIKeyByHash(ctx, want.Hash)
	if err != nil {
		t.Fatalf("APIKeyByHash: %v", err)
	}
	assertSameAPIKey(t, got, want)
}

func testGetUnknownAPIKey(t *testing.T, s registry.Store) {
	mustCreateAPIKey(t, s, newAPIKey("k1"))
	_, err := s.APIKeyByHash(t.Context(), []byte("no such hash"))
	if !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("APIKeyByHash(unknown) = %v, want ErrNotFound", err)
	}
}

func testCreateAPIKeyDuplicateID(t *testing.T, s registry.Store) {
	ctx := t.Context()
	first := newAPIKey("k1")
	mustCreateAPIKey(t, s, first)
	second := newAPIKey("k1")
	second.Hash = []byte("another hash")
	second.Role = "admin"
	if err := s.CreateAPIKey(ctx, second); !errors.Is(err, registry.ErrAlreadyExists) {
		t.Fatalf("CreateAPIKey(duplicate ID) = %v, want ErrAlreadyExists", err)
	}
	got, err := s.APIKeyByHash(ctx, first.Hash)
	if err != nil {
		t.Fatalf("APIKeyByHash: %v", err)
	}
	assertSameAPIKey(t, got, first)
	if _, err := s.APIKeyByHash(ctx, second.Hash); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("the refused key's hash is stored: %v", err)
	}
}

func testCreateAPIKeyDuplicateHash(t *testing.T, s registry.Store) {
	ctx := t.Context()
	first := newAPIKey("k1")
	mustCreateAPIKey(t, s, first)
	second := newAPIKey("k2")
	second.Hash = bytes.Clone(first.Hash)
	if err := s.CreateAPIKey(ctx, second); !errors.Is(err, registry.ErrAlreadyExists) {
		t.Fatalf("CreateAPIKey(duplicate hash) = %v, want ErrAlreadyExists", err)
	}
	got, err := s.APIKeyByHash(ctx, first.Hash)
	if err != nil {
		t.Fatalf("APIKeyByHash: %v", err)
	}
	assertSameAPIKey(t, got, first)
	list, err := s.ListAPIKeys(ctx)
	if err != nil {
		t.Fatalf("ListAPIKeys: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("ListAPIKeys = %d keys after a refused create, want 1", len(list))
	}
}

func testListAPIKeys(t *testing.T, s registry.Store) {
	ctx := t.Context()
	got, err := s.ListAPIKeys(ctx)
	if err != nil {
		t.Fatalf("ListAPIKeys: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ListAPIKeys on an empty store = %d keys", len(got))
	}

	base := time.Date(2026, 10, 15, 9, 0, 0, 0, time.UTC)
	// Created out of order on purpose: two share a timestamp, so the ID
	// breaks the tie, and the newest is created first.
	newest := newAPIKey("k9")
	newest.CreatedAt = base.Add(time.Hour)
	tieB := newAPIKey("kb")
	tieB.CreatedAt = base
	tieA := newAPIKey("ka")
	tieA.CreatedAt = base
	for _, k := range []*registry.APIKey{newest, tieB, tieA} {
		mustCreateAPIKey(t, s, k)
	}
	want := []*registry.APIKey{tieA, tieB, newest}

	got, err = s.ListAPIKeys(ctx)
	if err != nil {
		t.Fatalf("ListAPIKeys: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("ListAPIKeys = %d keys, want %d", len(got), len(want))
	}
	for i := range want {
		assertSameAPIKey(t, got[i], want[i])
	}
}

func testDeleteAPIKey(t *testing.T, s registry.Store) {
	ctx := t.Context()
	gone := newAPIKey("k1")
	kept := newAPIKey("k2")
	mustCreateAPIKey(t, s, gone)
	mustCreateAPIKey(t, s, kept)
	if err := s.DeleteAPIKey(ctx, gone.ID); err != nil {
		t.Fatalf("DeleteAPIKey: %v", err)
	}
	if _, err := s.APIKeyByHash(ctx, gone.Hash); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("APIKeyByHash after delete = %v, want ErrNotFound", err)
	}
	if err := s.DeleteAPIKey(ctx, gone.ID); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("second DeleteAPIKey = %v, want ErrNotFound", err)
	}
	got, err := s.APIKeyByHash(ctx, kept.Hash)
	if err != nil {
		t.Fatalf("APIKeyByHash(kept) after deleting another: %v", err)
	}
	assertSameAPIKey(t, got, kept)
}

func testDeleteUnknownAPIKey(t *testing.T, s registry.Store) {
	err := s.DeleteAPIKey(t.Context(), "nobody")
	if !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("DeleteAPIKey(unknown) = %v, want ErrNotFound", err)
	}
}

func testAPIKeyCopies(t *testing.T, s registry.Store) {
	ctx := t.Context()
	k := newAPIKey("k1")
	mustCreateAPIKey(t, s, k)
	original := *k
	original.Hash = bytes.Clone(k.Hash)

	// Changing the key passed to CreateAPIKey changes nothing stored.
	k.Role = "changed"
	k.Hash[0] = '?'
	got, err := s.APIKeyByHash(ctx, original.Hash)
	if err != nil {
		t.Fatalf("APIKeyByHash: %v", err)
	}
	assertSameAPIKey(t, got, &original)

	// Changing a returned key changes nothing stored either.
	got.Role = "changed again"
	got.Hash[0] = '?'
	again, err := s.APIKeyByHash(ctx, original.Hash)
	if err != nil {
		t.Fatalf("APIKeyByHash: %v", err)
	}
	assertSameAPIKey(t, again, &original)

	list, err := s.ListAPIKeys(ctx)
	if err != nil {
		t.Fatalf("ListAPIKeys: %v", err)
	}
	list[0].Role = "changed through the list"
	again, err = s.APIKeyByHash(ctx, original.Hash)
	if err != nil {
		t.Fatalf("APIKeyByHash: %v", err)
	}
	assertSameAPIKey(t, again, &original)
}

func testTxRollbackAPIKeys(t *testing.T, s registry.Store) {
	ctx := t.Context()
	kept := newAPIKey("k1")
	mustCreateAPIKey(t, s, kept)

	errBoom := errors.New("boom")
	err := s.InTransaction(ctx, func(tx registry.Tx) error {
		if err := tx.DeleteAPIKey(ctx, kept.ID); err != nil {
			return err
		}
		if _, err := tx.APIKeyByHash(ctx, kept.Hash); !errors.Is(err, registry.ErrNotFound) {
			return fmt.Errorf("key after DeleteAPIKey inside the transaction = %w, want ErrNotFound", err)
		}
		added := newAPIKey("k2")
		if err := tx.CreateAPIKey(ctx, added); err != nil {
			return err
		}
		if _, err := tx.APIKeyByHash(ctx, added.Hash); err != nil {
			return fmt.Errorf("key after CreateAPIKey inside the transaction: %w", err)
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("InTransaction = %v, want the callback's error", err)
	}
	got, err := s.APIKeyByHash(ctx, kept.Hash)
	if err != nil {
		t.Fatalf("APIKeyByHash after rollback: %v, want it kept", err)
	}
	assertSameAPIKey(t, got, kept)
	if _, err := s.APIKeyByHash(ctx, newAPIKey("k2").Hash); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("APIKeyByHash(k2) after rollback = %v, want ErrNotFound", err)
	}
}

// newAPIKey returns a key whose hash is derived from its ID, so two keys
// with different IDs have different hashes unless a test says otherwise.
func newAPIKey(id string) *registry.APIKey {
	return &registry.APIKey{
		ID:        id,
		Name:      "key " + id,
		Role:      "member",
		Hash:      []byte("hash-of-" + id),
		CreatedAt: time.Date(2026, 10, 15, 9, 0, 0, 500, time.UTC),
	}
}

func mustCreateAPIKey(t *testing.T, s registry.Store, k *registry.APIKey) {
	t.Helper()
	if err := s.CreateAPIKey(t.Context(), k); err != nil {
		t.Fatalf("CreateAPIKey(%s): %v", k.ID, err)
	}
}

func assertSameAPIKey(t *testing.T, got, want *registry.APIKey) {
	t.Helper()
	if got == nil {
		t.Fatal("got a nil API key")
	}
	if got.ID != want.ID {
		t.Errorf("ID = %q, want %q", got.ID, want.ID)
	}
	if got.Name != want.Name {
		t.Errorf("Name = %q, want %q", got.Name, want.Name)
	}
	if got.Role != want.Role {
		t.Errorf("Role = %q, want %q", got.Role, want.Role)
	}
	if !bytes.Equal(got.Hash, want.Hash) {
		t.Errorf("Hash = %q, want %q", got.Hash, want.Hash)
	}
	if !got.CreatedAt.Equal(want.CreatedAt) {
		t.Errorf("CreatedAt = %v, want %v", got.CreatedAt, want.CreatedAt)
	}
}
