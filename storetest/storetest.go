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
		{"agent keeps its zone", testAgentZone},
		{"agent keeps its stream", testAgentStream},
		{"agent keeps its issuance", testAgentIssuance},
		{"transactions on one agent are serialised", testTransactionsSerialised},
		{"append then list events", testAppendThenListEvents},
		{"events are numbered in append order", testEventSequence},
		{"events page with after and limit", testEventsPage},
		{"events of an unknown agent", testEventsUnknown},
		{"events are copied in and out", testEventsCopies},
		{"event append rolls back with the transaction", testEventRollsBack},
		{"transaction sees its own events", testTransactionSeesOwnEvents},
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
		a.OperationalKey.Equal(b.OperationalKey) &&
		a.Zone == b.Zone &&
		a.StreamID == b.StreamID &&
		reflect.DeepEqual(a.Issuance, b.Issuance)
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
	assert.ErrorIs(t, s.AppendEvent(ctx, event("a.example.test", t1)), context.Canceled, "AppendEvent")
	_, err = s.ListEvents(ctx, "a.example.test", 0, 0)
	assert.ErrorIs(t, err, context.Canceled, "ListEvents")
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
	events, err := s.ListEvents(context.Background(), "a.example.test", 0, 0)
	require.NoError(t, err)
	assert.Empty(t, events, "ListEvents after a refused append")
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
	want.Name = "Alice's agent"
	want.CapabilitiesURL = "https://alice.example.test/capabilities"
	want.OperationalKey = operationalKey(t, "ed25519-a")
	require.NoError(t, s.CreateAgent(context.Background(), want))
	got := mustGet(t, s, want.FQDN)
	wantEqual(t, got, want)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), got.OperationalKey.KID(), "the key comes back with its kid")
	assert.Equal(t, want.OperationalKey.Public(), got.OperationalKey.Public())

	// Update replaces every field, the key with a rotated one.
	changed := mustGet(t, s, want.FQDN)
	changed.Name = "renamed"
	changed.CapabilitiesURL = ""
	changed.OperationalKey = operationalKey(t, "ed25519-b")
	require.False(t, changed.OperationalKey.Equal(want.OperationalKey), "the rotated key differs")
	require.NoError(t, s.UpdateAgent(context.Background(), changed))
	wantEqual(t, mustGet(t, s, want.FQDN), changed)

	// An agent with none of them round-trips too, and lists with the rest.
	mustCreate(t, s, "b.example.test")
	wantEqual(t, mustGet(t, s, "b.example.test"), agent("b.example.test"))
	all, err := s.ListAgents(context.Background())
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
	all, err := s.ListAgents(context.Background())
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

// testAgentIssuance checks that the agent's ISSUANCE preparation
// round-trips as one value, that an update replaces it, that nil clears
// it, and that a stored preparation is a copy the caller cannot reach
// into.
func testAgentIssuance(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	want.StreamID = "c3RyZWFtLW9uZQ"
	want.Issuance = &registry.Issuance{Prepared: []byte(`{"kind":"dnsid.lifecycle"}`), State: registry.IssuancePrepared}
	require.NoError(t, s.CreateAgent(context.Background(), want))
	got := mustGet(t, s, want.FQDN)
	wantEqual(t, got, want)
	assert.Equal(t, "c3RyZWFtLW9uZQ", got.StreamID)
	require.NotNil(t, got.Issuance)
	assert.Equal(t, registry.IssuancePrepared, got.Issuance.State)

	got.Issuance.Prepared[0] = 'x'
	assert.Equal(t, byte('{'), mustGet(t, s, want.FQDN).Issuance.Prepared[0], "the store hands out a copy")

	changed := mustGet(t, s, want.FQDN)
	changed.Issuance = &registry.Issuance{Prepared: []byte(`{"kind":"dnsid.lifecycle"}`), State: registry.IssuanceAccepted, EntryHash: "cd34", Index: 7, LogRef: "c2sp-tlog:public:https://registry.example.test/log#c3RyZWFtLW9uZQ@7"}
	require.NoError(t, s.UpdateAgent(context.Background(), changed))
	wantEqual(t, mustGet(t, s, want.FQDN), changed)

	changed.Issuance, changed.StreamID = nil, ""
	require.NoError(t, s.UpdateAgent(context.Background(), changed))
	got = mustGet(t, s, want.FQDN)
	assert.Nil(t, got.Issuance, "nil clears the preparation")
	assert.Empty(t, got.StreamID)

	mustCreate(t, s, "b.example.test")
	all, err := s.ListAgents(context.Background())
	require.NoError(t, err)
	require.Len(t, all, 2)
	assert.Nil(t, all[1].Issuance, "an agent stored without a preparation has none")
}

// testAgentStream checks that the agent's stream round-trips, that an
// update replaces it, and that an agent stored without one has none.
func testAgentStream(t *testing.T, s registry.Store) {
	want := agent("a.example.test")
	want.StreamID = "c3RyZWFtLW9uZQ"
	require.NoError(t, s.CreateAgent(context.Background(), want))
	wantEqual(t, mustGet(t, s, want.FQDN), want)

	changed := mustGet(t, s, want.FQDN)
	changed.StreamID = "c3RyZWFtLXR3bw"
	require.NoError(t, s.UpdateAgent(context.Background(), changed))
	wantEqual(t, mustGet(t, s, want.FQDN), changed)

	mustCreate(t, s, "b.example.test")
	assert.Empty(t, mustGet(t, s, "b.example.test").StreamID, "an agent stored without a stream has none")
}

// event is the registration's event for the agent at fqdn, at the given
// time: PENDING to PROVISIONING, which carries no reason.
func event(fqdn string, at time.Time) *registry.Event {
	return &registry.Event{FQDN: fqdn, From: dnsidlog.AgentStatePending, To: dnsidlog.AgentStateProvisioning, At: at}
}

// mustAppend appends the events in order and returns them as stored.
func mustAppend(t *testing.T, s registry.Store, events ...*registry.Event) {
	t.Helper()
	for i, e := range events {
		require.NoErrorf(t, s.AppendEvent(context.Background(), e), "AppendEvent(%d)", i)
	}
}

func mustListEvents(t *testing.T, s registry.Store, fqdn string, after int64, limit int) []*registry.Event {
	t.Helper()
	events, err := s.ListEvents(context.Background(), fqdn, after, limit)
	require.NoErrorf(t, err, "ListEvents(%s, %d, %d)", fqdn, after, limit)
	return events
}

// equalEvent compares events field by field, with the time by Equal.
func equalEvent(a, b *registry.Event) bool {
	return a.Sequence == b.Sequence &&
		a.FQDN == b.FQDN &&
		a.From == b.From &&
		a.To == b.To &&
		a.At.Equal(b.At) &&
		a.RevocationReason == b.RevocationReason
}

func wantEqualEvent(t *testing.T, got, want *registry.Event) {
	t.Helper()
	assert.Truef(t, equalEvent(got, want), "event = %+v, want %+v", got, want)
}

func testAppendThenListEvents(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test", "b.example.test")
	none := mustListEvents(t, s, "a.example.test", 0, 0)
	assert.Empty(t, none, "an agent starts with no events")

	first := event("a.example.test", t0)
	revoked := &registry.Event{FQDN: "a.example.test", From: dnsidlog.AgentStateProvisioning, To: dnsidlog.AgentStateRevoked, At: t1, RevocationReason: "keyCompromise"}
	other := event("b.example.test", t0)
	mustAppend(t, s, first, other, revoked)
	assert.Positive(t, first.Sequence, "AppendEvent assigns the sequence number")

	got := mustListEvents(t, s, "a.example.test", 0, 0)
	require.Len(t, got, 2, "the other agent's event is not listed")
	wantEqualEvent(t, got[0], first)
	wantEqualEvent(t, got[1], revoked)
	assert.Equal(t, "keyCompromise", got[1].RevocationReason)
	got = mustListEvents(t, s, "b.example.test", 0, 0)
	require.Len(t, got, 1)
	wantEqualEvent(t, got[0], other)
}

func testEventSequence(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test", "b.example.test")
	var last int64
	for i := range 5 {
		fqdn := "a.example.test"
		if i%2 == 1 {
			fqdn = "b.example.test"
		}
		e := event(fqdn, t0.Add(time.Duration(i)*time.Second))
		mustAppend(t, s, e)
		assert.Greaterf(t, e.Sequence, last, "event %d is numbered after the one before", i)
		last = e.Sequence
	}
	got := mustListEvents(t, s, "a.example.test", 0, 0)
	require.Len(t, got, 3)
	for i := 1; i < len(got); i++ {
		assert.Greater(t, got[i].Sequence, got[i-1].Sequence, "oldest first")
		assert.True(t, got[i].At.After(got[i-1].At), "oldest first")
	}
}

// testEventsPage walks a longer list with after and limit and sees every
// event exactly once, in order, with a limit of zero or less meaning all.
func testEventsPage(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test", "b.example.test")
	const n = 7
	want := make([]*registry.Event, 0, n)
	for i := range n {
		e := event("a.example.test", t0.Add(time.Duration(i)*time.Second))
		mustAppend(t, s, e, event("b.example.test", t0))
		want = append(want, e)
	}

	var got []*registry.Event
	var after int64
	for pages := 0; ; pages++ {
		require.Less(t, pages, n, "paging never ends")
		page := mustListEvents(t, s, "a.example.test", after, 3)
		if len(page) == 0 {
			break
		}
		assert.LessOrEqual(t, len(page), 3, "the page is at most the limit")
		got = append(got, page...)
		after = page[len(page)-1].Sequence
	}
	require.Len(t, got, n, "every event exactly once")
	for i := range want {
		wantEqualEvent(t, got[i], want[i])
	}

	assert.Len(t, mustListEvents(t, s, "a.example.test", 0, 0), n, "limit 0 means all")
	assert.Len(t, mustListEvents(t, s, "a.example.test", 0, -1), n, "a negative limit means all")
	assert.Len(t, mustListEvents(t, s, "a.example.test", 0, 100), n, "a limit past the end gives what there is")
	assert.Len(t, mustListEvents(t, s, "a.example.test", want[n-1].Sequence, 0), 0, "nothing after the last")
	assert.Len(t, mustListEvents(t, s, "a.example.test", want[1].Sequence, 1), 1)
	wantEqualEvent(t, mustListEvents(t, s, "a.example.test", want[1].Sequence, 1)[0], want[2])
}

func testEventsUnknown(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	for _, fqdn := range []string{"", "b.example.test", "A.example.test"} {
		err := s.AppendEvent(context.Background(), event(fqdn, t0))
		assert.ErrorIsf(t, err, registry.ErrAgentNotFound, "AppendEvent(%q)", fqdn)
		events, err := s.ListEvents(context.Background(), fqdn, 0, 0)
		assert.ErrorIsf(t, err, registry.ErrAgentNotFound, "ListEvents(%q)", fqdn)
		assert.Nilf(t, events, "ListEvents(%q)", fqdn)
	}
	assert.Empty(t, mustListEvents(t, s, "a.example.test", 0, 0), "a refused append stored nothing")
}

func testEventsCopies(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	e := event("a.example.test", t0)
	mustAppend(t, s, e)
	stored := *e
	e.RevocationReason = "keyCompromise"
	e.To = dnsidlog.AgentStateRevoked
	got := mustListEvents(t, s, "a.example.test", 0, 0)
	require.Len(t, got, 1)
	wantEqualEvent(t, got[0], &stored)

	got[0].To = dnsidlog.AgentStateRetired
	again := mustListEvents(t, s, "a.example.test", 0, 0)
	require.Len(t, again, 1)
	wantEqualEvent(t, again[0], &stored)
}

func testEventRollsBack(t *testing.T, s registry.Store) {
	mustCreate(t, s, "a.example.test")
	boom := errors.New("boom")
	err := s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.AppendEvent(context.Background(), event("a.example.test", t0)); err != nil {
			return err
		}
		return boom
	})
	require.ErrorIs(t, err, boom)
	assert.Empty(t, mustListEvents(t, s, "a.example.test", 0, 0), "the event rolled back with the transaction")

	// An agent created in a rolled-back transaction takes its events
	// with it.
	err = s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.CreateAgent(context.Background(), agent("b.example.test")); err != nil {
			return err
		}
		if err := tx.AppendEvent(context.Background(), event("b.example.test", t0)); err != nil {
			return err
		}
		return boom
	})
	require.ErrorIs(t, err, boom)
	_, err = s.ListEvents(context.Background(), "b.example.test", 0, 0)
	assert.ErrorIs(t, err, registry.ErrAgentNotFound)
}

func testTransactionSeesOwnEvents(t *testing.T, s registry.Store) {
	err := s.InTransaction(context.Background(), func(tx registry.Store) error {
		if err := tx.CreateAgent(context.Background(), agent("a.example.test")); err != nil {
			return err
		}
		e := event("a.example.test", t0)
		if err := tx.AppendEvent(context.Background(), e); err != nil {
			return err
		}
		got, err := tx.ListEvents(context.Background(), "a.example.test", 0, 0)
		if err != nil {
			return err
		}
		if assert.Len(t, got, 1, "ListEvents inside the transaction") {
			wantEqualEvent(t, got[0], e)
		}
		return nil
	})
	require.NoError(t, err, "InTransaction")
	assert.Len(t, mustListEvents(t, s, "a.example.test", 0, 0), 1, "the event committed")
}
