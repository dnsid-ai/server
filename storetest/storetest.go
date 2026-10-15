// Package storetest is the contract every registry.Store honours. A store's
// own tests call Run with a function that opens a fresh, empty store, and
// the suite exercises the data methods for agents, challenges and events,
// the sentinel errors, paging, copy semantics and InTransaction against it.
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
		{"list pages by FQDN", testListPages},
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
		{"append event assigns the sequence", testAppendEvent},
		{"events are newest first per agent", testEventsPerAgent},
		{"events page by sequence", testEventsPage},
		{"events of an unknown agent are empty", testEventsUnknown},
		{"events are copied in and out", testEventCopies},
		{"event timestamps keep their precision", testEventTimestamps},
		{"transaction reads its own events", testTxReadsOwnEvents},
		{"transaction rolls back events", testTxRollbackEvents},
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
	a.KeyHistory = append(a.KeyHistory, a.OperationalKey)
	a.OperationalKey = registry.Key{JWK: []byte(`{"kty":"OKP","crv":"Ed25519","x":"updated"}`), Since: a.CreatedAt.Add(time.Second)}
	a.LogStream = "stream-after-update"
	a.SelfManaged = true
	a.LogHead = registry.LogHead{Seq: 2, Index: 41, EventID: "event-two", EntryHash: "hash-two"}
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
	got, err := s.ListAgents(ctx, "", 0)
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

	got, err = s.ListAgents(ctx, "", 0)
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
	original.OperationalKey.JWK = bytes.Clone(a.OperationalKey.JWK)

	// Changing the agent passed to CreateAgent changes nothing stored.
	a.State = registry.StateRevoked
	a.OperationalKey.JWK[0] = '?'
	got, err := s.Agent(ctx, original.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, got, &original)

	// Changing a returned agent changes nothing stored either.
	got.State = registry.StateRevoked
	got.OperationalKey.JWK[0] = '?'
	again, err := s.Agent(ctx, original.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	assertSameAgent(t, again, &original)

	// The same holds for ListAgents.
	list, err := s.ListAgents(ctx, "", 0)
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
	list, err := s.ListAgents(ctx, "", 0)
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

		list, err := tx.ListAgents(ctx, "", 0)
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
				list, err := tx.ListAgents(ctx, "", 0)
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
	list, err := s.ListAgents(ctx, "", 0)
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
		{"ListAgents", func() error { _, err := s.ListAgents(ctx, "", 0); return err }},
		{"PutChallenge", func() error { return s.PutChallenge(ctx, newChallenge(a.FQDN)) }},
		{"Challenge", func() error { _, err := s.Challenge(ctx, a.FQDN); return err }},
		{"DeleteChallenge", func() error { return s.DeleteChallenge(ctx, a.FQDN) }},
		{"CreateAPIKey", func() error { return s.CreateAPIKey(ctx, newAPIKey("k1")) }},
		{"APIKeyByHash", func() error { _, err := s.APIKeyByHash(ctx, newAPIKey("k1").Hash); return err }},
		{"ListAPIKeys", func() error { _, err := s.ListAPIKeys(ctx); return err }},
		{"DeleteAPIKey", func() error { return s.DeleteAPIKey(ctx, "k1") }},
		{"AppendEvent", func() error { return s.AppendEvent(ctx, newEvent(a.FQDN)) }},
		{"Events", func() error { _, err := s.Events(ctx, a.FQDN, 0, 0); return err }},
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
	if events, err := s.Events(t.Context(), a.FQDN, 0, 0); err != nil || len(events) != 0 {
		t.Fatalf("AppendEvent with a cancelled context stored an event: %v, %v", events, err)
	}
}

func testListPages(t *testing.T, s registry.Store) {
	ctx := t.Context()
	names := []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test", "e.example.test"}
	for _, fqdn := range names {
		mustCreate(t, s, newAgent(fqdn))
	}
	var got []string
	after := ""
	for range len(names) + 1 {
		page, err := s.ListAgents(ctx, after, 2)
		if err != nil {
			t.Fatalf("ListAgents(%q, 2): %v", after, err)
		}
		if len(page) == 0 {
			break
		}
		if len(page) > 2 {
			t.Fatalf("ListAgents(%q, 2) = %d agents", after, len(page))
		}
		for _, a := range page {
			got = append(got, a.FQDN)
		}
		after = page[len(page)-1].FQDN
	}
	if fmt.Sprint(got) != fmt.Sprint(names) {
		t.Fatalf("paged ListAgents = %v, want %v", got, names)
	}
	page, err := s.ListAgents(ctx, "e.example.test", 0)
	if err != nil || len(page) != 0 {
		t.Fatalf("ListAgents after the last = %v, %v; want none", page, err)
	}
	page, err = s.ListAgents(ctx, "b.example.test", 0)
	if err != nil || len(page) != 3 || page[0].FQDN != "c.example.test" {
		t.Fatalf("ListAgents after b with no limit = %v, %v; want c, d, e", page, err)
	}
}

func testAppendEvent(t *testing.T, s registry.Store) {
	ctx := t.Context()
	mustCreate(t, s, newAgent("a.example.test"))
	first := newEvent("a.example.test")
	if err := s.AppendEvent(ctx, first); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}
	if first.Seq <= 0 {
		t.Fatalf("AppendEvent left Seq = %d, want a positive sequence", first.Seq)
	}
	second := newEvent("a.example.test")
	second.Type, second.From, second.To = registry.EventIssuance, registry.StateProvisioning, registry.StateActive
	second.At = first.At.Add(time.Second)
	if err := s.AppendEvent(ctx, second); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}
	if second.Seq <= first.Seq {
		t.Fatalf("second Seq = %d, want above the first %d", second.Seq, first.Seq)
	}
	got, err := s.Events(ctx, "a.example.test", 0, 0)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("Events = %d events, want 2", len(got))
	}
	assertSameEvent(t, got[0], second)
	assertSameEvent(t, got[1], first)
}

func testEventsPerAgent(t *testing.T, s registry.Store) {
	ctx := t.Context()
	var want []*registry.Event
	for i, fqdn := range []string{"a.example.test", "b.example.test", "a.example.test", "a.example.test", "b.example.test"} {
		e := newEvent(fqdn)
		e.Actor = fmt.Sprintf("actor-%d", i)
		mustAppendEvent(t, s, e)
		if fqdn == "a.example.test" {
			want = append(want, e)
		}
	}
	got, err := s.Events(ctx, "a.example.test", 0, 0)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("Events = %d events, want %d", len(got), len(want))
	}
	for i := range want {
		assertSameEvent(t, got[i], want[len(want)-1-i])
	}
}

func testEventsPage(t *testing.T, s registry.Store) {
	ctx := t.Context()
	var all []*registry.Event
	for i := range 5 {
		e := newEvent("a.example.test")
		e.Actor = fmt.Sprintf("actor-%d", i)
		mustAppendEvent(t, s, e)
		all = append(all, e)
	}
	mustAppendEvent(t, s, newEvent("b.example.test"))

	page, err := s.Events(ctx, "a.example.test", 0, 2)
	if err != nil {
		t.Fatalf("Events(0, 2): %v", err)
	}
	if len(page) != 2 {
		t.Fatalf("Events(0, 2) = %d events, want 2", len(page))
	}
	assertSameEvent(t, page[0], all[4])
	assertSameEvent(t, page[1], all[3])

	page, err = s.Events(ctx, "a.example.test", page[1].Seq, 2)
	if err != nil {
		t.Fatalf("Events(before, 2): %v", err)
	}
	if len(page) != 2 {
		t.Fatalf("Events(before, 2) = %d events, want 2", len(page))
	}
	assertSameEvent(t, page[0], all[2])
	assertSameEvent(t, page[1], all[1])

	page, err = s.Events(ctx, "a.example.test", page[1].Seq, 2)
	if err != nil {
		t.Fatalf("Events(before, 2) last page: %v", err)
	}
	if len(page) != 1 {
		t.Fatalf("last page = %d events, want 1", len(page))
	}
	assertSameEvent(t, page[0], all[0])

	page, err = s.Events(ctx, "a.example.test", page[0].Seq, 2)
	if err != nil || len(page) != 0 {
		t.Fatalf("Events past the first = %v, %v; want none", page, err)
	}
	page, err = s.Events(ctx, "a.example.test", all[2].Seq, 0)
	if err != nil || len(page) != 2 {
		t.Fatalf("Events(before the third, no limit) = %d events, %v; want 2", len(page), err)
	}
}

func testEventsUnknown(t *testing.T, s registry.Store) {
	got, err := s.Events(t.Context(), "nobody.example.test", 0, 0)
	if err != nil {
		t.Fatalf("Events(unknown) = %v, want no error", err)
	}
	if len(got) != 0 {
		t.Fatalf("Events(unknown) = %d events, want none", len(got))
	}
}

func testEventCopies(t *testing.T, s registry.Store) {
	ctx := t.Context()
	e := newEvent("a.example.test")
	mustAppendEvent(t, s, e)
	original := *e

	e.Actor = "changed"
	got, err := s.Events(ctx, original.FQDN, 0, 0)
	if err != nil || len(got) != 1 {
		t.Fatalf("Events = %v, %v", got, err)
	}
	assertSameEvent(t, got[0], &original)

	got[0].Actor = "changed again"
	again, err := s.Events(ctx, original.FQDN, 0, 0)
	if err != nil || len(again) != 1 {
		t.Fatalf("Events = %v, %v", again, err)
	}
	assertSameEvent(t, again[0], &original)
}

func testEventTimestamps(t *testing.T, s registry.Store) {
	ctx := t.Context()
	e := newEvent("a.example.test")
	e.At = time.Date(2026, 10, 15, 9, 0, 0, 123456789, time.FixedZone("plus2", 2*60*60))
	mustAppendEvent(t, s, e)
	got, err := s.Events(ctx, e.FQDN, 0, 0)
	if err != nil || len(got) != 1 {
		t.Fatalf("Events = %v, %v", got, err)
	}
	assertSameEvent(t, got[0], e)
}

func testTxReadsOwnEvents(t *testing.T, s registry.Store) {
	ctx := t.Context()
	e := newEvent("a.example.test")
	err := s.InTransaction(ctx, func(tx registry.Tx) error {
		if err := tx.AppendEvent(ctx, e); err != nil {
			return err
		}
		got, err := tx.Events(ctx, e.FQDN, 0, 0)
		if err != nil {
			return err
		}
		if len(got) != 1 {
			return fmt.Errorf("events inside the transaction = %d, want 1", len(got))
		}
		assertSameEvent(t, got[0], e)
		return nil
	})
	if err != nil {
		t.Fatalf("InTransaction: %v", err)
	}
}

func testTxRollbackEvents(t *testing.T, s registry.Store) {
	ctx := t.Context()
	kept := newEvent("a.example.test")
	mustAppendEvent(t, s, kept)

	errBoom := errors.New("boom")
	err := s.InTransaction(ctx, func(tx registry.Tx) error {
		if err := tx.AppendEvent(ctx, newEvent("a.example.test")); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("InTransaction = %v, want the callback's error", err)
	}
	got, err := s.Events(ctx, kept.FQDN, 0, 0)
	if err != nil || len(got) != 1 {
		t.Fatalf("Events after rollback = %v, %v; want the one kept", got, err)
	}
	assertSameEvent(t, got[0], kept)

	// The sequence carries on above the kept event, whether or not the
	// store reuses the number the rolled-back event had.
	next := newEvent("a.example.test")
	mustAppendEvent(t, s, next)
	if next.Seq <= kept.Seq {
		t.Fatalf("Seq after rollback = %d, want above %d", next.Seq, kept.Seq)
	}
}

func newEvent(fqdn string) *registry.Event {
	return &registry.Event{
		FQDN:  fqdn,
		Type:  registry.EventRegistration,
		From:  registry.StatePending,
		To:    registry.StateProvisioning,
		Actor: "tester",
		At:    time.Date(2026, 10, 15, 9, 0, 0, 500, time.UTC),
	}
}

func mustAppendEvent(t *testing.T, s registry.Store, e *registry.Event) {
	t.Helper()
	if err := s.AppendEvent(t.Context(), e); err != nil {
		t.Fatalf("AppendEvent(%s): %v", e.FQDN, err)
	}
}

func assertSameEvent(t *testing.T, got, want *registry.Event) {
	t.Helper()
	if got == nil {
		t.Fatal("got a nil event")
	}
	if got.Seq != want.Seq {
		t.Errorf("Seq = %d, want %d", got.Seq, want.Seq)
	}
	if got.FQDN != want.FQDN {
		t.Errorf("FQDN = %q, want %q", got.FQDN, want.FQDN)
	}
	if got.Type != want.Type || got.From != want.From || got.To != want.To {
		t.Errorf("Type/From/To = %s/%s/%s, want %s/%s/%s", got.Type, got.From, got.To, want.Type, want.From, want.To)
	}
	if got.Reason != want.Reason {
		t.Errorf("Reason = %q, want %q", got.Reason, want.Reason)
	}
	if got.Actor != want.Actor {
		t.Errorf("Actor = %q, want %q", got.Actor, want.Actor)
	}
	if !got.At.Equal(want.At) {
		t.Errorf("At = %v, want %v", got.At, want.At)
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
		OperationalKey:   registry.Key{JWK: []byte(`{"kty":"OKP","crv":"Ed25519","x":"` + fqdn + `"}`), Since: created},
		LogStream:        "stream-" + fqdn,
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
	if !bytes.Equal(got.OperationalKey.JWK, want.OperationalKey.JWK) || !got.OperationalKey.Since.Equal(want.OperationalKey.Since) {
		t.Errorf("OperationalKey = %+v, want %+v", got.OperationalKey, want.OperationalKey)
	}
	if len(got.KeyHistory) != len(want.KeyHistory) {
		t.Errorf("KeyHistory has %d keys, want %d", len(got.KeyHistory), len(want.KeyHistory))
	} else {
		for i := range want.KeyHistory {
			if !bytes.Equal(got.KeyHistory[i].JWK, want.KeyHistory[i].JWK) || !got.KeyHistory[i].Since.Equal(want.KeyHistory[i].Since) {
				t.Errorf("KeyHistory[%d] = %+v, want %+v", i, got.KeyHistory[i], want.KeyHistory[i])
			}
		}
	}
	if got.SelfManaged != want.SelfManaged {
		t.Errorf("SelfManaged = %v, want %v", got.SelfManaged, want.SelfManaged)
	}
	if got.RevocationReason != want.RevocationReason {
		t.Errorf("RevocationReason = %q, want %q", got.RevocationReason, want.RevocationReason)
	}
	if got.LogStream != want.LogStream {
		t.Errorf("LogStream = %q, want %q", got.LogStream, want.LogStream)
	}
	if got.LogHead != want.LogHead {
		t.Errorf("LogHead = %+v, want %+v", got.LogHead, want.LogHead)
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
