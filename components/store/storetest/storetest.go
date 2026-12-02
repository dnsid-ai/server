// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package storetest is the contract every registry.Store must honour. Run
// drives a store through the behaviour registry relies on, so the memory
// store and any other implementation pass one suite.
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

var (
	t0 = time.Date(2026, time.October, 14, 12, 0, 0, 0, time.UTC)
	t1 = t0.Add(time.Minute)
	t2 = t1.Add(time.Minute)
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
		{"list pages in FQDN order", testListPages},
		{"list after a name not in the store", testListAfterUnknown},
		{"transaction commits", testTransactionCommits},
		{"transaction rolls back on error", testTransactionRollsBack},
		{"transaction sees its own writes", testTransactionSeesOwnWrites},
		{"transaction rolls back on cancel", testTransactionRollsBackOnCancel},
		{"nested transaction joins", testNestedTransactionJoins},
		{"ended context", testEndedContext},
		{"agent keeps its name, capabilities URL and key", testAgentFields},
		{"agent keeps its creation time", testAgentCreatedAt},
		{"agent keeps its zone", testAgentZone},
		{"agent keeps its stream", testAgentStream},
		{"agent keeps its chain head", testAgentHead},
		{"transactions on one agent are serialised", testTransactionsSerialised},
		{"a name registers again once its agent ended", testNameReused},
		{"a name registered again in the same second", testNameReusedSameTime},
		{"a live agent holds its name", testLiveHoldsName},
		{"update of an ended agent leaves the current one", testUpdateEnded},
		{"a rolled-back reuse leaves both agents", testReuseRollsBack},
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
		a.Cancelled == b.Cancelled &&
		a.DisplayName == b.DisplayName &&
		a.CapabilitiesURL == b.CapabilitiesURL &&
		a.OperationalKey.Equal(b.OperationalKey) &&
		a.Zone == b.Zone &&
		a.StreamID == b.StreamID &&
		reflect.DeepEqual(a.Head, b.Head)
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
	want.Cancelled = true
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
	all, err := s.ListAgents(context.Background(), "", 0)
	require.NoError(t, err)
	assert.Len(t, all, 1, "ListAgents after a refused update")
}

func testListEmpty(t *testing.T, s registry.Store) {
	all, err := s.ListAgents(context.Background(), "", 0)
	require.NoError(t, err)
	assert.Empty(t, all)
}

func testListOrdered(t *testing.T, s registry.Store) {
	mustCreate(t, s, "c.example.test", "a.example.test", "b.example.test")
	all, err := s.ListAgents(context.Background(), "", 0)
	require.NoError(t, err)
	want := []string{"a.example.test", "b.example.test", "c.example.test"}
	require.Len(t, all, len(want))
	for i, fqdn := range want {
		wantEqual(t, all[i], agent(fqdn))
	}
}

// testListPages walks a longer list with after and limit and checks the
// pages cover it exactly once, in order, with next_cursor's rule: a page
// shorter than the limit is the last.
func testListPages(t *testing.T, s registry.Store) {
	want := []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test", "e.example.test", "f.example.test", "g.example.test"}
	mustCreate(t, s, "g.example.test", "c.example.test", "a.example.test", "f.example.test", "b.example.test", "e.example.test", "d.example.test")

	var got []string
	after := ""
	for pages := 0; ; pages++ {
		require.Less(t, pages, 10, "the walk does not end")
		page, err := s.ListAgents(context.Background(), after, 3)
		require.NoError(t, err)
		require.LessOrEqual(t, len(page), 3, "a page holds at most limit agents")
		for _, a := range page {
			got = append(got, a.FQDN)
		}
		if len(page) < 3 {
			break
		}
		after = page[len(page)-1].FQDN
	}
	assert.Equal(t, want, got, "the pages cover the list exactly once")

	// A limit larger than the list, or none, returns the rest in one page.
	rest, err := s.ListAgents(context.Background(), "c.example.test", 100)
	require.NoError(t, err)
	assert.Equal(t, want[3:], fqdns(rest))
	all, err := s.ListAgents(context.Background(), "", 0)
	require.NoError(t, err)
	assert.Equal(t, want, fqdns(all))
	last, err := s.ListAgents(context.Background(), "g.example.test", 3)
	require.NoError(t, err)
	assert.Empty(t, last, "nothing sorts after the last name")
}

// testListAfterUnknown checks that after a name the store does not hold
// the list starts at the next name in order, so a cursor stays valid
// when the agent it named is gone.
func testListAfterUnknown(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test", "c.example.test", "e.example.test")
	for after, want := range map[string][]string{
		"b.example.test": {"c.example.test", "e.example.test"},
		"d.example.test": {"e.example.test"},
		"":               {"a.example.test", "c.example.test", "e.example.test"},
		"z.example.test": nil,
	} {
		got, err := s.ListAgents(context.Background(), after, 0)
		require.NoErrorf(t, err, "ListAgents(after %q)", after)
		assert.Equalf(t, want, fqdns(got), "ListAgents(after %q)", after)
	}
}

// fqdns is the names of agents, in order.
func fqdns(agents []*registry.Agent) []string {
	var out []string
	for _, a := range agents {
		out = append(out, a.FQDN)
	}
	return out
}

func testListCopies(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	all, err := s.ListAgents(context.Background(), "", 0)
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
		all, err := tx.ListAgents(context.Background(), "", 0)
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
	_, err = s.ListAgents(ctx, "", 0)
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

// operationalKey parses the fixture called name the way the registry
// does, so a bare fixture comes back completed. The store keeps the key's
// JSON; it does not read it.
func operationalKey(t *testing.T, name string) registry.OperationalKey {
	t.Helper()
	key, err := registry.ParseOperationalKey(testkeys.JWK(t, name))
	require.NoError(t, err)
	return key
}

func testAgentFields(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	want.DisplayName = "Alice's agent"
	want.CapabilitiesURL = "https://alice.example.test/capabilities"
	want.OperationalKey = operationalKey(t, "ed25519-a")
	require.NoError(t, s.CreateAgent(context.Background(), want))
	got := mustGet(t, s, want.FQDN)
	wantEqual(t, got, want)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), got.OperationalKey.KID(), "the key comes back with its kid")
	assert.Equal(t, want.OperationalKey.Public(), got.OperationalKey.Public())

	// Update replaces every field, the key with a rotated one.
	changed := mustGet(t, s, want.FQDN)
	changed.DisplayName = "renamed"
	changed.CapabilitiesURL = ""
	changed.OperationalKey = operationalKey(t, "ed25519-b")
	require.False(t, changed.OperationalKey.Equal(want.OperationalKey), "the rotated key differs")
	require.NoError(t, s.UpdateAgent(context.Background(), changed))
	wantEqual(t, mustGet(t, s, want.FQDN), changed)

	// An agent with none of them round-trips too, and lists with the rest.
	mustCreate(t, s, "b.example.test")
	wantEqual(t, mustGet(t, s, "b.example.test"), agent("b.example.test"))
	all, err := s.ListAgents(context.Background(), "", 0)
	require.NoError(t, err)
	require.Len(t, all, 2)
	wantEqual(t, all[0], changed)

	// A key the registry completed comes back with the kid and alg it was
	// given, since the store holds the completed JSON.
	bare := agent("c.example.test")
	bare.OperationalKey = operationalKey(t, "ed25519-bare")
	require.NotEmpty(t, bare.OperationalKey.KID(), "the registry names a key sent without a kid")
	require.NoError(t, s.CreateAgent(context.Background(), bare))
	got = mustGet(t, s, bare.FQDN)
	wantEqual(t, got, bare)
	assert.Equal(t, bare.OperationalKey.KID(), got.OperationalKey.KID(), "the completed kid survives the store")
	stored, err := json.Marshal(got.OperationalKey)
	require.NoError(t, err)
	assert.Contains(t, string(stored), `"alg":"EdDSA"`, "the completed alg survives the store")
}

// testAgentCreatedAt checks that the creation time is its own column: it
// round-trips to the nanosecond apart from the transition time, since the
// ISSUANCE entry is rebuilt from it, and survives an update that moves
// the agent on.
func testAgentCreatedAt(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	want.CreatedAt = t0.Add(-time.Hour - time.Second/2 - time.Nanosecond)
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

// testAgentZone checks that the zone the agent was registered under
// round-trips through create, get, update and list, and that an agent
// stored without one has none.
func testAgentZone(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	want.Zone = "example.test"
	require.NoError(t, s.CreateAgent(context.Background(), want))
	got := mustGet(t, s, want.FQDN)
	assert.Equal(t, "example.test", got.Zone)
	wantEqual(t, got, want)

	// Update writes the zone with the other fields; the registry never
	// changes it, but the store stores what it is given.
	changed := mustGet(t, s, want.FQDN)
	require.NoError(t, changed.Transition(dnsidlog.AgentStateProvisioning, t1))
	changed.Zone = "other.example.test"
	require.NoError(t, s.UpdateAgent(context.Background(), changed))
	got = mustGet(t, s, want.FQDN)
	assert.Equal(t, "other.example.test", got.Zone, "Zone after an update")
	wantEqual(t, got, changed)

	mustCreate(t, s, "b.example.test")
	all, err := s.ListAgents(context.Background(), "", 0)
	require.NoError(t, err)
	require.Len(t, all, 2)
	assert.Equal(t, "other.example.test", all[0].Zone)
	assert.Empty(t, all[1].Zone, "an agent stored without a zone has none")
}

// testTransactionsSerialised is the guarantee the registry's activation
// path rests on (slice 5's ISSUANCE entry): many transactions that each
// read one agent, check it is PROVISIONING and move it to ACTIVE run one
// after another, so exactly one finds it PROVISIONING and the agent
// transitions once.
func testTransactionsSerialised(t *testing.T, s registry.Store) {
	a := agent("a.example.test")
	require.NoError(t, a.Transition(dnsidlog.AgentStateProvisioning, t0))
	require.NoError(t, s.CreateAgent(context.Background(), a))

	errNotProvisioning := errors.New("not provisioning")
	const callers = 16
	results := make(chan error, callers)
	start := make(chan struct{})
	for range callers {
		go func() {
			<-start // every caller is ready before any begins
			results <- s.InTransaction(context.Background(), func(tx registry.Store) error {
				got, err := tx.GetAgent(context.Background(), a.FQDN)
				if err != nil {
					return err
				}
				if got.State != dnsidlog.AgentStateProvisioning {
					return errNotProvisioning
				}
				if err := got.Transition(dnsidlog.AgentStateActive, t1); err != nil {
					return err
				}
				return tx.UpdateAgent(context.Background(), got)
			})
		}()
	}
	close(start)
	won := 0
	for range callers {
		err := <-results
		if err == nil {
			won++
			continue
		}
		assert.ErrorIs(t, err, errNotProvisioning)
	}
	assert.Equal(t, 1, won, "transactions that found the agent PROVISIONING")
	got := mustGet(t, s, a.FQDN)
	assert.Equal(t, dnsidlog.AgentStateActive, got.State)
}

// testAgentHead checks that the agent's chain head round-trips as a
// value, that an update replaces it, that nil clears it, and that what is
// stored is a copy the caller cannot reach into.
func testAgentHead(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	require.NoError(t, s.CreateAgent(context.Background(), want))
	assert.Nil(t, mustGet(t, s, want.FQDN).Head, "an agent stored without a head has none")

	changed := mustGet(t, s, want.FQDN)
	changed.Head = &registry.ChainHead{Type: dnsidlog.LogEventRevocation, Sequence: 1, EventID: "J-odfRVwktq5YRgXEesz663r5AYJbYgT6qhwmfnyjxQ", EntryHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", StateHash: "ookppISqCyyMne2rBNZ5doa2ULLu1zBG74iGCx7UAC8", Index: 9}
	require.NoError(t, s.UpdateAgent(context.Background(), changed))
	wantEqual(t, mustGet(t, s, want.FQDN), changed)
	mustGet(t, s, want.FQDN).Head.Index = 0
	assert.Equal(t, uint64(9), mustGet(t, s, want.FQDN).Head.Index, "the store hands out a copy of the head")

	changed.Head = nil
	require.NoError(t, s.UpdateAgent(context.Background(), changed))
	assert.Nil(t, mustGet(t, s, want.FQDN).Head, "nil clears the head")
}

// testAgentStream checks that the agent's stream round-trips, that an
// update names the agent by it, and that an agent stored without one has
// none.
func testAgentStream(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	want.StreamID = "c3RyZWFtLW9uZQ"
	require.NoError(t, s.CreateAgent(context.Background(), want))
	wantEqual(t, mustGet(t, s, want.FQDN), want)

	other := mustGet(t, s, want.FQDN)
	other.StreamID = "c3RyZWFtLXR3bw"
	other.DisplayName = "renamed"
	require.ErrorIs(t, s.UpdateAgent(context.Background(), other), registry.ErrAgentNotFound, "UpdateAgent of another stream")
	wantEqual(t, mustGet(t, s, want.FQDN), want)

	mustCreate(t, s, "b.example.test")
	assert.Empty(t, mustGet(t, s, "b.example.test").StreamID, "an agent stored without a stream has none")
}

// registration is an agent at fqdn on stream, created at created and
// PROVISIONING.
func registration(t *testing.T, fqdn, stream string, created time.Time) *registry.Agent {
	t.Helper()
	a := registry.NewAgent(fqdn, created)
	a.StreamID = stream
	require.NoError(t, a.Transition(dnsidlog.AgentStateProvisioning, created))
	return a
}

// ended stores a at its name, then revokes it.
func ended(t *testing.T, s registry.Store, a *registry.Agent) *registry.Agent {
	t.Helper()
	require.NoError(t, s.CreateAgent(context.Background(), a))
	require.NoError(t, a.Revoke("cessationOfOperation", a.CreatedAt))
	require.NoError(t, s.UpdateAgent(context.Background(), a))
	return a
}

// testNameReusedSameTime checks that of two agents at a name with the
// same creation time, the one created last is current, since the registry
// records times to the second.
func testNameReusedSameTime(t *testing.T, s registry.Store) {
	// Each name's streams sort one way and the other, so neither order
	// of stream IDs can stand in for the order of creation.
	for name, streams := range map[string][2]string{"a.example.test": {"aaa", "zzz"}, "b.example.test": {"zzz", "aaa"}} {
		ended(t, s, registration(t, name, streams[0], t0))
		next := registration(t, name, streams[1], t0)
		require.NoError(t, s.CreateAgent(context.Background(), next))
		wantEqual(t, mustGet(t, s, name), next)
	}
	all, err := s.ListAgents(context.Background(), "", 0)
	require.NoError(t, err)
	require.Len(t, all, 2)
	for _, a := range all {
		assert.Equal(t, dnsidlog.AgentStateProvisioning, a.State, "the list shows the agent created last")
	}
}

// testNameReused checks that a name whose agent is REVOKED or RETIRED
// takes a new agent beside it, which a lookup by name and the list then
// answer with.
func testNameReused(t *testing.T, s registry.Store) {
	old := ended(t, s, registration(t, "a.example.test", "old", t0))
	next := registration(t, "a.example.test", "new", t1)
	require.NoError(t, s.CreateAgent(context.Background(), next))
	wantEqual(t, mustGet(t, s, "a.example.test"), next)

	mustCreate(t, s, "b.example.test")
	all, err := s.ListAgents(context.Background(), "", 0)
	require.NoError(t, err)
	require.Len(t, all, 2, "the list shows a name once")
	wantEqual(t, all[0], next)

	// Once the new agent ends too, the name answers with the one created
	// last, and frees again.
	require.NoError(t, next.Transition(dnsidlog.AgentStateActive, t1))
	require.NoError(t, next.Transition(dnsidlog.AgentStateRetired, t1))
	require.NoError(t, s.UpdateAgent(context.Background(), next))
	wantEqual(t, mustGet(t, s, "a.example.test"), next)
	third := registration(t, "a.example.test", "third", t2)
	require.NoError(t, s.CreateAgent(context.Background(), third))
	wantEqual(t, mustGet(t, s, "a.example.test"), third)
	require.NotEqual(t, old.StreamID, third.StreamID)
}

// testLiveHoldsName checks that a name with a live agent, in any state
// but REVOKED and RETIRED, takes no other, and that a stream is taken for
// good.
func testLiveHoldsName(t *testing.T, s registry.Store) {
	for i, state := range []dnsidlog.AgentState{dnsidlog.AgentStatePending, dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateActive} {
		fqdn := string(rune('a'+i)) + ".example.test"
		live := registry.NewAgent(fqdn, t0)
		live.StreamID = "live"
		live.State = state
		require.NoError(t, s.CreateAgent(context.Background(), live))
		require.ErrorIsf(t, s.CreateAgent(context.Background(), registration(t, fqdn, "other", t1)), registry.ErrAgentExists, "CreateAgent beside a %s agent", state)
		wantEqual(t, mustGet(t, s, fqdn), live)
	}

	old := ended(t, s, registration(t, "z.example.test", "old", t0))
	require.ErrorIs(t, s.CreateAgent(context.Background(), registration(t, "z.example.test", "old", t1)), registry.ErrAgentExists, "CreateAgent on an ended agent's stream")
	wantEqual(t, mustGet(t, s, "z.example.test"), old)
}

// testUpdateEnded checks that an update names its agent by its stream,
// so writing the ended agent at a reused name leaves the new one as it is.
func testUpdateEnded(t *testing.T, s registry.Store) {
	old := ended(t, s, registration(t, "a.example.test", "old", t0))
	next := registration(t, "a.example.test", "new", t1)
	require.NoError(t, s.CreateAgent(context.Background(), next))

	old.DisplayName = "renamed"
	require.NoError(t, s.UpdateAgent(context.Background(), old))
	wantEqual(t, mustGet(t, s, "a.example.test"), next)

	// The ended agent took the write: moving the new one aside shows it.
	require.NoError(t, next.Revoke("cessationOfOperation", t1))
	require.NoError(t, s.UpdateAgent(context.Background(), next))
	require.NoError(t, s.CreateAgent(context.Background(), registration(t, "a.example.test", "third", t2)))
	all, err := s.ListAgents(context.Background(), "", 0)
	require.NoError(t, err)
	require.Len(t, all, 1)
	assert.Equal(t, "third", all[0].StreamID)
}

// testReuseRollsBack checks that a transaction that registers a name
// again and fails leaves the ended agent as the current one and stores
// nothing new.
func testReuseRollsBack(t *testing.T, s registry.Store) {
	old := ended(t, s, registration(t, "a.example.test", "old", t0))
	boom := errors.New("boom")
	err := s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.CreateAgent(context.Background(), registration(t, "a.example.test", "new", t1)); err != nil {
			return err
		}
		got, err := tx.GetAgent(context.Background(), "a.example.test")
		if err != nil {
			return err
		}
		assert.Equal(t, "new", got.StreamID, "GetAgent inside the transaction")
		return boom
	})
	require.ErrorIs(t, err, boom)
	wantEqual(t, mustGet(t, s, "a.example.test"), old)
	all, err := s.ListAgents(context.Background(), "", 0)
	require.NoError(t, err)
	require.Len(t, all, 1)
	wantEqual(t, all[0], old)
}
