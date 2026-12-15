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
// fresh, empty store, so newStore must return a new one on every call and
// close it when the t it is given ends.
func Run(t *testing.T, newStore func(t *testing.T) registry.Store) {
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
		{"delete", testDelete},
		{"list empty", testListEmpty},
		{"list ordered by FQDN", testListOrdered},
		{"list returns copies", testListCopies},
		{"list pages in FQDN order", testListPages},
		{"list after a position no agent holds", testListAfterGone},
		{"list in each sort and direction", testListSorts},
		{"list a reused name with equal times", testListReusedTie},
		{"list from a name", testListFrom},
		{"list filters", testListFilters},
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
		{"a transaction waiting on a deleted agent reads what remains", testWaiterAfterDelete},
		{"a name registers again once its agent ended", testNameReused},
		{"a name registered again in the same second", testNameReusedSameTime},
		{"a name registered again at an earlier time", testNameReusedEarlier},
		{"a live agent stored before an ended one", testLiveBeforeEnded},
		{"a live agent holds its name", testLiveHoldsName},
		{"update of an ended agent leaves the current one", testUpdateEnded},
		{"a rolled-back reuse leaves both agents", testReuseRollsBack},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.run(t, newStore(t))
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
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Len(t, all, 1, "ListAgents after a refused update")
}

// testDelete checks that a delete removes one registration: a missing one
// is ErrAgentNotFound, and the name then answers with its ended one and
// frees for a new agent.
func testDelete(t *testing.T, s registry.Store) {
	ctx := context.Background()
	old := ended(t, s, registration(t, "a.example.test", "old", t0))
	live := registration(t, "a.example.test", "live", t1)
	require.NoError(t, s.CreateAgent(ctx, live))
	mustCreate(t, s, "b.example.test")

	require.NoError(t, s.DeleteAgent(ctx, "a.example.test", "live"))
	wantEqual(t, mustGet(t, s, "a.example.test"), old)
	require.ErrorIs(t, s.DeleteAgent(ctx, "a.example.test", "live"), registry.ErrAgentNotFound, "a second delete")
	require.ErrorIs(t, s.DeleteAgent(ctx, "c.example.test", ""), registry.ErrAgentNotFound, "an unknown name")
	wantEqual(t, mustGet(t, s, "b.example.test"), agent("b.example.test"))

	next := registration(t, "a.example.test", "next", t2)
	require.NoError(t, s.CreateAgent(ctx, next), "the name is free")
	require.NoError(t, s.DeleteAgent(ctx, "b.example.test", ""))
	_, err := s.GetAgent(ctx, "b.example.test")
	require.ErrorIs(t, err, registry.ErrAgentNotFound)
}

func testListEmpty(t *testing.T, s registry.Store) {
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Empty(t, all)
}

func testListOrdered(t *testing.T, s registry.Store) {
	mustCreate(t, s, "c.example.test", "a.example.test", "b.example.test")
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	want := []string{"a.example.test", "b.example.test", "c.example.test"}
	require.Len(t, all, len(want))
	for i, fqdn := range want {
		wantEqual(t, all[i], agent(fqdn))
	}
}

// testListPages walks a longer list a page at a time, each page starting
// after the last agent of the one before, and checks the pages cover it
// exactly once, in order: a page shorter than the limit is the last.
func testListPages(t *testing.T, s registry.Store) {
	want := []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test", "e.example.test", "f.example.test", "g.example.test"}
	mustCreate(t, s, "g.example.test", "c.example.test", "a.example.test", "f.example.test", "b.example.test", "e.example.test", "d.example.test")

	var got []string
	q := registry.ListQuery{Limit: 3}
	for pages := 0; ; pages++ {
		require.Less(t, pages, 10, "the walk does not end")
		page, err := s.ListAgents(context.Background(), q)
		require.NoError(t, err)
		require.LessOrEqual(t, len(page), 3, "a page holds at most limit agents")
		for _, a := range page {
			got = append(got, a.FQDN)
		}
		if len(page) < 3 {
			break
		}
		last := page[len(page)-1].Position(q.Sort)
		q.After = &last
	}
	assert.Equal(t, want, got, "the pages cover the list exactly once")

	// A limit larger than the list, or none, returns the rest in one page.
	rest, err := s.ListAgents(context.Background(), registry.ListQuery{After: &registry.ListPosition{FQDN: "c.example.test"}, Limit: 100})
	require.NoError(t, err)
	assert.Equal(t, want[3:], fqdns(rest))
	last, err := s.ListAgents(context.Background(), registry.ListQuery{After: &registry.ListPosition{FQDN: "g.example.test"}, Limit: 3})
	require.NoError(t, err)
	assert.Empty(t, last, "nothing sorts after the last name")
}

// testListAfterGone checks that a position whose agent the store does not
// hold continues at the next agent in order, so a walk survives a
// position no row holds.
func testListAfterGone(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test", "c.example.test", "e.example.test")
	for after, want := range map[string][]string{
		"b.example.test": {"c.example.test", "e.example.test"},
		"d.example.test": {"e.example.test"},
		"z.example.test": nil,
	} {
		got, err := s.ListAgents(context.Background(), registry.ListQuery{After: &registry.ListPosition{FQDN: after}})
		require.NoErrorf(t, err, "ListAgents(after %q)", after)
		assert.Equalf(t, want, fqdns(got), "ListAgents(after %q)", after)
	}
}

// listFixture stores registrations that differ in every field a list
// sorts or filters on, and in its tie-breaks: several share a second, and
// c.example.test is registered twice.
//
//	agent              zone          created  state         at  reason
//	a.example.test/s1  example.test  t0       ACTIVE        t2
//	b.example.test/s1  other.test    t1       PROVISIONING  t1
//	c.example.test/old example.test  t0       REVOKED       t1  keyCompromise
//	c.example.test/new example.test  t2       PROVISIONING  t2
//	d.example.test/s1  example.test  t1       REVOKED       t2  cessationOfOperation
//	e.example.test/s1  example.test  t1       RETIRED       t2
//	f.example.test/s1  example.test  t1       ACTIVE        t1
func listFixture(t *testing.T, s registry.Store) {
	t.Helper()
	for _, f := range []struct {
		fqdn, stream, zone string
		created            time.Time
		state              dnsidlog.AgentState
		at                 time.Time
		reason             string
	}{
		{"a.example.test", "s1", "example.test", t0, dnsidlog.AgentStateActive, t2, ""},
		{"b.example.test", "s1", "other.test", t1, dnsidlog.AgentStateProvisioning, t1, ""},
		{"c.example.test", "old", "example.test", t0, dnsidlog.AgentStateRevoked, t1, "keyCompromise"},
		{"c.example.test", "new", "example.test", t2, dnsidlog.AgentStateProvisioning, t2, ""},
		{"d.example.test", "s1", "example.test", t1, dnsidlog.AgentStateRevoked, t2, "cessationOfOperation"},
		{"e.example.test", "s1", "example.test", t1, dnsidlog.AgentStateRetired, t2, ""},
		{"f.example.test", "s1", "example.test", t1, dnsidlog.AgentStateActive, t1, ""},
	} {
		a := registry.NewAgent(f.fqdn, f.created)
		a.StreamID, a.Zone, a.State, a.LastTransitionAt = f.stream, f.zone, f.state, f.at
		a.RevocationReason = f.reason
		require.NoErrorf(t, s.CreateAgent(context.Background(), a), "CreateAgent(%s/%s)", f.fqdn, f.stream)
	}
}

// rows is each agent as fqdn/stream, in order.
func rows(agents []*registry.Agent) []string {
	var out []string
	for _, a := range agents {
		out = append(out, a.FQDN+"/"+a.StreamID)
	}
	return out
}

// listOrders is the fixture's order under each sort and direction: the
// sort key, then the FQDN, then the stream, all one way.
var listOrders = []struct {
	name string
	q    registry.ListQuery
	want []string
}{
	{"fqdn asc", registry.ListQuery{}, []string{"a.example.test/s1", "b.example.test/s1", "c.example.test/new", "c.example.test/old", "d.example.test/s1", "e.example.test/s1", "f.example.test/s1"}},
	{"fqdn desc", registry.ListQuery{Descending: true}, []string{"f.example.test/s1", "e.example.test/s1", "d.example.test/s1", "c.example.test/old", "c.example.test/new", "b.example.test/s1", "a.example.test/s1"}},
	{"created_at asc", registry.ListQuery{Sort: registry.ListByCreatedAt}, []string{"a.example.test/s1", "c.example.test/old", "b.example.test/s1", "d.example.test/s1", "e.example.test/s1", "f.example.test/s1", "c.example.test/new"}},
	{"created_at desc", registry.ListQuery{Sort: registry.ListByCreatedAt, Descending: true}, []string{"c.example.test/new", "f.example.test/s1", "e.example.test/s1", "d.example.test/s1", "b.example.test/s1", "c.example.test/old", "a.example.test/s1"}},
	{"last_transition_at asc", registry.ListQuery{Sort: registry.ListByLastTransitionAt}, []string{"b.example.test/s1", "c.example.test/old", "f.example.test/s1", "a.example.test/s1", "c.example.test/new", "d.example.test/s1", "e.example.test/s1"}},
	{"last_transition_at desc", registry.ListQuery{Sort: registry.ListByLastTransitionAt, Descending: true}, []string{"e.example.test/s1", "d.example.test/s1", "c.example.test/new", "a.example.test/s1", "f.example.test/s1", "c.example.test/old", "b.example.test/s1"}},
}

// testListSorts checks every sort and direction, ties included, and that
// pages of two, each after the last agent of the one before, walk it
// exactly once.
func testListSorts(t *testing.T, s registry.Store) {
	listFixture(t, s)
	for _, tc := range listOrders {
		t.Run(tc.name, func(t *testing.T) {
			all, err := s.ListAgents(context.Background(), tc.q)
			require.NoError(t, err)
			assert.Equal(t, tc.want, rows(all))

			var walked []string
			q := tc.q
			q.Limit = 2
			for pages := 0; pages < 10; pages++ {
				page, err := s.ListAgents(context.Background(), q)
				require.NoError(t, err)
				walked = append(walked, rows(page)...)
				if len(page) < q.Limit {
					break
				}
				last := page[len(page)-1].Position(q.Sort)
				q.After = &last
			}
			assert.Equal(t, tc.want, walked, "pages of two walk the list once")
		})
	}
}

// testListReusedTie walks two registrations of one name, created and
// moved at the same time, a row at a time under each sort and direction:
// the stream breaks the tie, in the query's direction.
func testListReusedTie(t *testing.T, s registry.Store) {
	for _, stream := range []string{"s1", "s2"} {
		a := registry.NewAgent("a.example.test", t1)
		a.StreamID = stream
		if stream == "s1" {
			a.State = dnsidlog.AgentStateRetired
		}
		require.NoError(t, s.CreateAgent(context.Background(), a))
	}
	for _, sort := range []registry.ListSort{registry.ListByFQDN, registry.ListByCreatedAt, registry.ListByLastTransitionAt} {
		for _, desc := range []bool{false, true} {
			want := []string{"a.example.test/s1", "a.example.test/s2"}
			if desc {
				want = []string{"a.example.test/s2", "a.example.test/s1"}
			}
			q := registry.ListQuery{Sort: sort, Descending: desc, Limit: 1}
			var walked []string
			for range 5 {
				page, err := s.ListAgents(context.Background(), q)
				require.NoError(t, err)
				if len(page) == 0 {
					break
				}
				walked = append(walked, rows(page)...)
				last := page[0].Position(sort)
				q.After = &last
			}
			assert.Equalf(t, want, walked, "sort %d, descending %t", sort, desc)
		}
	}
}

// testListFrom checks that From starts at the name, inclusive, or at the
// next one in the query's direction when no agent holds it.
func testListFrom(t *testing.T, s registry.Store) {
	listFixture(t, s)
	for _, tc := range []struct {
		from string
		desc bool
		want []string
	}{
		{"c.example.test", false, []string{"c.example.test/new", "c.example.test/old", "d.example.test/s1", "e.example.test/s1", "f.example.test/s1"}},
		{"c", false, []string{"c.example.test/new", "c.example.test/old", "d.example.test/s1", "e.example.test/s1", "f.example.test/s1"}},
		{"e.example.test", false, []string{"e.example.test/s1", "f.example.test/s1"}},
		{"z.example.test", false, nil},
		{"c.example.test", true, []string{"c.example.test/old", "c.example.test/new", "b.example.test/s1", "a.example.test/s1"}},
		{"bz", true, []string{"b.example.test/s1", "a.example.test/s1"}},
		{"a", true, nil},
	} {
		got, err := s.ListAgents(context.Background(), registry.ListQuery{From: tc.from, Descending: tc.desc})
		require.NoError(t, err)
		assert.Equalf(t, tc.want, rows(got), "From %q, descending %v", tc.from, tc.desc)
	}
	one, err := s.ListAgents(context.Background(), registry.ListQuery{From: "b.example.test", Limit: 1})
	require.NoError(t, err)
	assert.Equal(t, []string{"b.example.test/s1"}, rows(one), "From with a limit of one finds the name")
}

// testListFilters checks each filter alone and in combination, in FQDN
// order.
func testListFilters(t *testing.T, s registry.Store) {
	listFixture(t, s)
	live := []dnsidlog.AgentState{dnsidlog.AgentStatePending, dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateVerifying, dnsidlog.AgentStateActive}
	for name, tc := range map[string]struct {
		q    registry.ListQuery
		want []string
	}{
		"live states":            {registry.ListQuery{States: live}, []string{"a.example.test/s1", "b.example.test/s1", "c.example.test/new", "f.example.test/s1"}},
		"REVOKED":                {registry.ListQuery{States: []dnsidlog.AgentState{dnsidlog.AgentStateRevoked}}, []string{"c.example.test/old", "d.example.test/s1"}},
		"ended":                  {registry.ListQuery{States: []dnsidlog.AgentState{dnsidlog.AgentStateRevoked, dnsidlog.AgentStateRetired}}, []string{"c.example.test/old", "d.example.test/s1", "e.example.test/s1"}},
		"created since t1":       {registry.ListQuery{CreatedSince: t1}, []string{"b.example.test/s1", "c.example.test/new", "d.example.test/s1", "e.example.test/s1", "f.example.test/s1"}},
		"created before t1":      {registry.ListQuery{CreatedBefore: t1}, []string{"a.example.test/s1", "c.example.test/old"}},
		"created in [t1, t2)":    {registry.ListQuery{CreatedSince: t1, CreatedBefore: t2}, []string{"b.example.test/s1", "d.example.test/s1", "e.example.test/s1", "f.example.test/s1"}},
		"transitioned since t2":  {registry.ListQuery{TransitionedSince: t2}, []string{"a.example.test/s1", "c.example.test/new", "d.example.test/s1", "e.example.test/s1"}},
		"transitioned before t2": {registry.ListQuery{TransitionedBefore: t2}, []string{"b.example.test/s1", "c.example.test/old", "f.example.test/s1"}},
		"zone":                   {registry.ListQuery{Zone: "other.test"}, []string{"b.example.test/s1"}},
		"zone and live":          {registry.ListQuery{Zone: "example.test", States: live}, []string{"a.example.test/s1", "c.example.test/new", "f.example.test/s1"}},
		"reason":                 {registry.ListQuery{RevocationReason: "keyCompromise"}, []string{"c.example.test/old"}},
		"another reason":         {registry.ListQuery{RevocationReason: "cessationOfOperation"}, []string{"d.example.test/s1"}},
		"limit":                  {registry.ListQuery{Limit: 2}, []string{"a.example.test/s1", "b.example.test/s1"}},
		"no match":               {registry.ListQuery{Zone: "none.test"}, nil},
	} {
		got, err := s.ListAgents(context.Background(), tc.q)
		require.NoErrorf(t, err, name)
		assert.Equalf(t, tc.want, rows(got), name)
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
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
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
		all, err := tx.ListAgents(context.Background(), registry.ListQuery{})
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
	_, err = s.ListAgents(ctx, registry.ListQuery{})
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
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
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
// round-trips to the microsecond, the finest a Postgres timestamp keeps,
// apart from the transition time, since the ISSUANCE entry is rebuilt from
// it, and survives an update that moves the agent on.
func testAgentCreatedAt(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	want.CreatedAt = t0.Add(-time.Hour - time.Second/2 - time.Microsecond)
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
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	require.Len(t, all, 2)
	assert.Equal(t, "other.example.test", all[0].Zone)
	assert.Empty(t, all[1].Zone, "an agent stored without a zone has none")
}

// serialisedWindow is how long the first transaction waits for the second
// to read before it writes. On a store without serialisation the second
// transaction read within 112 ms (cold Postgres pool, -race, CPU
// oversubscribed), so 1 s leaves room for a slower runner (#307).
const serialisedWindow = time.Second

// testTransactionsSerialised checks that of two transactions that read and
// write one agent, the second reads only after the first commits, so
// exactly one finds it PROVISIONING and the agent transitions once.
func testTransactionsSerialised(t *testing.T, s registry.Store) {
	ctx := context.Background()
	a := agent("a.example.test")
	require.NoError(t, a.Transition(dnsidlog.AgentStateProvisioning, t0))
	require.NoError(t, s.CreateAgent(ctx, a))

	errNotProvisioning := errors.New("not provisioning")
	activate := func(tx registry.Store, got *registry.Agent) error {
		if got.State != dnsidlog.AgentStateProvisioning {
			return errNotProvisioning
		}
		if err := got.Transition(dnsidlog.AgentStateActive, t1); err != nil {
			return err
		}
		return tx.UpdateAgent(ctx, got)
	}
	secondRead := make(chan struct{})
	secondDone := make(chan error, 1)
	secondStarted := false
	errFirst := s.InTransaction(ctx, func(firstTx registry.Store) error {
		firstGot, err := firstTx.GetAgent(ctx, a.FQDN)
		if err != nil {
			return err
		}
		secondStarted = true
		go func() {
			secondDone <- s.InTransaction(ctx, func(secondTx registry.Store) error {
				secondGot, err := secondTx.GetAgent(ctx, a.FQDN)
				close(secondRead)
				if err != nil {
					return err
				}
				return activate(secondTx, secondGot)
			})
		}()
		select {
		case <-secondRead:
		case <-time.After(serialisedWindow):
		}
		return activate(firstTx, firstGot)
	})
	require.Truef(t, secondStarted, "first transaction ended before it read the agent: %v", errFirst)
	errSecond := <-secondDone
	won := 0
	for _, err := range []error{errFirst, errSecond} {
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

// testWaiterAfterDelete checks that a transaction reading a name while
// another deletes its live agent reads after the delete commits, and so
// finds the ended agent left at the name.
func testWaiterAfterDelete(t *testing.T, s registry.Store) {
	ctx := context.Background()
	old := ended(t, s, registration(t, "a.example.test", "old", t0))
	live := registration(t, "a.example.test", "live", t1)
	require.NoError(t, s.CreateAgent(ctx, live))

	secondRead := make(chan struct{})
	secondDone := make(chan error, 1)
	var secondGot *registry.Agent
	require.NoError(t, s.InTransaction(ctx, func(firstTx registry.Store) error {
		if _, err := firstTx.GetAgent(ctx, live.FQDN); err != nil {
			return err
		}
		go func() {
			secondDone <- s.InTransaction(ctx, func(secondTx registry.Store) error {
				var err error
				secondGot, err = secondTx.GetAgent(ctx, live.FQDN)
				close(secondRead)
				return err
			})
		}()
		select {
		case <-secondRead:
		case <-time.After(serialisedWindow):
		}
		return firstTx.DeleteAgent(ctx, live.FQDN, live.StreamID)
	}))
	require.NoError(t, <-secondDone, "GetAgent in the waiting transaction")
	wantEqual(t, secondGot, old)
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
// same creation time, the one stored last is current.
func testNameReusedSameTime(t *testing.T, s registry.Store) {
	// Each name's streams sort one way and the other, so neither order
	// of stream IDs can stand in for the order of storing.
	for name, streams := range map[string][2]string{"a.example.test": {"aaa", "zzz"}, "b.example.test": {"zzz", "aaa"}} {
		ended(t, s, registration(t, name, streams[0], t0))
		next := registration(t, name, streams[1], t0)
		require.NoError(t, s.CreateAgent(context.Background(), next))
		wantEqual(t, mustGet(t, s, name), next)
	}
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Len(t, all, 4, "the list shows every registration")
	live, err := s.ListAgents(context.Background(), registry.ListQuery{States: []dnsidlog.AgentState{dnsidlog.AgentStateProvisioning}})
	require.NoError(t, err)
	assert.Len(t, live, 2, "one live registration per name")
}

// testNameReusedEarlier checks that the agent stored last at a name is
// current even when its creation time is earlier, as after a clock step.
func testNameReusedEarlier(t *testing.T, s registry.Store) {
	ended(t, s, registration(t, "a.example.test", "old", t1))
	next := registration(t, "a.example.test", "new", t0)
	require.NoError(t, s.CreateAgent(context.Background(), next))
	wantEqual(t, mustGet(t, s, "a.example.test"), next)

	// Once it ends too, the one stored last is still current.
	require.NoError(t, next.Revoke("cessationOfOperation", t0))
	require.NoError(t, s.UpdateAgent(context.Background(), next))
	wantEqual(t, mustGet(t, s, "a.example.test"), next)
}

// testLiveBeforeEnded checks that a live agent stays current when an ended
// one at its name was stored after it, as a table copied out of order leaves.
func testLiveBeforeEnded(t *testing.T, s registry.Store) {
	live := registration(t, "a.example.test", "live", t0)
	require.NoError(t, s.CreateAgent(context.Background(), live))
	revoked := registration(t, "a.example.test", "revoked", t1)
	require.NoError(t, revoked.Revoke("cessationOfOperation", t1))
	require.NoError(t, s.CreateAgent(context.Background(), revoked))
	wantEqual(t, mustGet(t, s, "a.example.test"), live)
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
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Equal(t, []string{"a.example.test/new", "a.example.test/old", "b.example.test/"}, rows(all), "the list shows each registration")
	live, err := s.ListAgents(context.Background(), registry.ListQuery{States: []dnsidlog.AgentState{dnsidlog.AgentStatePending, dnsidlog.AgentStateProvisioning}})
	require.NoError(t, err)
	require.Len(t, live, 2, "the live list shows a name once")
	wantEqual(t, live[0], next)

	// Once the new agent ends too, the name answers with the one stored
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

	// The ended agent took the write, which the list of every
	// registration shows.
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	require.Equal(t, []string{"a.example.test/new", "a.example.test/old"}, rows(all))
	wantEqual(t, all[0], next)
	wantEqual(t, all[1], old)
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
	all, err := s.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	require.Len(t, all, 1)
	wantEqual(t, all[0], old)
}
