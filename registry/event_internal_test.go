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

package registry

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/testkeys"
)

// TestEventTypesForEveryTransition walks the transition table: the
// registration is CREATED, entering ACTIVE, REVOKED or RETIRED is the
// event of that name, and a cancel, which enters no state, is CANCELLED.
func TestEventTypesForEveryTransition(t *testing.T) {
	want := map[dnsidlog.AgentState]EventType{
		dnsidlog.AgentStateActive:  EventActive,
		dnsidlog.AgentStateRevoked: EventRevoked,
		dnsidlog.AgentStateRetired: EventRetired,
	}
	moves := 0
	for from, tos := range transitions {
		for _, to := range tos {
			moves++
			e := Event{FQDN: "alice.agents.example.test", From: from, To: to}
			if from == dnsidlog.AgentStatePending && to == dnsidlog.AgentStateProvisioning {
				assert.Equal(t, EventCreated, e.Type(), "the registration")
				continue
			}
			assert.Equalf(t, want[to], e.Type(), "%s to %s", from, to)
		}
	}
	assert.Equal(t, 6, moves, "every move the table allows was covered")
	assert.Equal(t, EventCancelled, Event{From: dnsidlog.AgentStateProvisioning}.Type(), "a cancel")
}

// recordingSink keeps every event it is given.
type recordingSink struct{ events []Event }

func (s *recordingSink) Emit(_ context.Context, e Event) { s.events = append(s.events, e) }

// TestEventsEmittedAfterCommit: the registration, an activation and a
// revoke each emit one event with the states, the time and the reason; a
// refused move, an unknown agent, a move that fails and a name already
// taken emit nothing, since nothing committed.
func TestEventsEmittedAfterCommit(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	provider := &countingProvider{fakeProvider: newFakeProvider("agents.example.test")}
	store := &fakeStore{agents: make(map[string]*Agent)}
	sink := &recordingSink{}
	r, err := New(store, Options{Zone: "agents.example.test", Signer: newFixtureSigner(t), DNSProvider: provider, TransparencyLog: &memoryLog{}, Events: sink, Now: func() time.Time { return t0 }})
	require.NoError(t, err)
	key, err := ParseOperationalKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
	require.NoError(t, err)

	_, err = r.Create(t.Context(), CreateRequest{FQDN: fqdn, OperationalKey: key})
	require.NoError(t, err)
	require.Len(t, sink.events, 1)
	assert.Equal(t, Event{FQDN: fqdn, From: dnsidlog.AgentStatePending, To: dnsidlog.AgentStateProvisioning, At: t0}, sink.events[0])
	assert.Equal(t, EventCreated, sink.events[0].Type())

	moveErr := errors.New("the move is refused")
	_, err = r.transition(t.Context(), fqdn, func(*Agent) error { return moveErr })
	require.ErrorIs(t, err, moveErr)
	_, err = r.Create(t.Context(), CreateRequest{FQDN: fqdn, OperationalKey: key})
	require.NoError(t, err, "the same registration again is a replay")
	other, err := ParseOperationalKey(testkeys.JWK(t, "ed25519-b"))
	require.NoError(t, err)
	_, err = r.Create(t.Context(), CreateRequest{FQDN: fqdn, OperationalKey: other})
	require.ErrorIs(t, err, ErrAgentExists)
	assert.Len(t, sink.events, 1, "a rolled-back transition, a replay or a refused registration emits nothing")

	_, err = r.transition(t.Context(), fqdn, activate)
	require.NoError(t, err)
	require.Len(t, sink.events, 2)
	assert.Equal(t, Event{FQDN: fqdn, From: dnsidlog.AgentStateProvisioning, To: dnsidlog.AgentStateActive, At: t0}, sink.events[1])

	later := t0.Add(time.Hour)
	_, err = r.transition(t.Context(), fqdn, func(a *Agent) error { return a.Revoke("keyCompromise", later) })
	require.NoError(t, err)
	require.Len(t, sink.events, 3)
	assert.Equal(t, Event{FQDN: fqdn, From: dnsidlog.AgentStateActive, To: dnsidlog.AgentStateRevoked, At: later, RevocationReason: "keyCompromise"}, sink.events[2])

	_, err = r.transition(t.Context(), fqdn, activate)
	var refused *TransitionError
	require.ErrorAs(t, err, &refused)
	_, err = r.transition(t.Context(), "nobody.agents.example.test", activate)
	require.ErrorIs(t, err, ErrAgentNotFound)
	assert.Len(t, sink.events, 3, "a refused move and an unknown agent emit nothing")
}

// TestLogEventSink pins the line the log plugin writes: the type, the
// agent, the states and the time, and the reason and log entry type only
// when the transition has them.
func TestLogEventSink(t *testing.T) {
	var buf bytes.Buffer
	sink := NewLogEventSink(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{ReplaceAttr: dropTime})))
	at := time.Date(2026, time.October, 27, 12, 0, 0, 0, time.FixedZone("plus-two", 2*60*60))

	sink.Emit(t.Context(), Event{FQDN: "alice.agents.example.test", From: dnsidlog.AgentStatePending, To: dnsidlog.AgentStateProvisioning, At: at})
	sink.Emit(t.Context(), Event{FQDN: "alice.agents.example.test", From: dnsidlog.AgentStateProvisioning, To: dnsidlog.AgentStateActive, At: at})
	sink.Emit(t.Context(), Event{FQDN: "alice.agents.example.test", From: dnsidlog.AgentStateActive, To: dnsidlog.AgentStateRevoked, At: at, RevocationReason: "keyCompromise"})
	assert.Equal(t, ""+
		"level=INFO msg=\"event CREATED\" agent=alice.agents.example.test from=PENDING to=PROVISIONING at=2026-10-27T10:00:00Z\n"+
		"level=INFO msg=\"event ACTIVE\" agent=alice.agents.example.test from=PROVISIONING to=ACTIVE at=2026-10-27T10:00:00Z\n"+
		"level=INFO msg=\"event REVOKED\" agent=alice.agents.example.test from=ACTIVE to=REVOKED at=2026-10-27T10:00:00Z reason=keyCompromise\n",
		buf.String())

	assert.NotNil(t, NewLogEventSink(nil).logger, "nil means the default logger")
}

// TestAdvanceHeadWithoutMoveEmitsNothing: a REVOCATION finish advances the
// head of an agent already REVOKED and emits no event, nor does a move
// that changes nothing; TestRevoke sees the ISSUANCE finish emit ACTIVE.
func TestAdvanceHeadWithoutMoveEmitsNothing(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, _, store := transitionRegistry(t)
	r.tlog = &memoryLog{}
	a := store.agents[fqdn]
	issuance, err := r.prepareIssuance(context.Background(), a, r.now())
	require.NoError(t, err)
	head, _, err := r.headAfter(a, &PendingEntry{FQDN: fqdn, Type: dnsidlog.LogEventIssuance, Entry: issuance})
	require.NoError(t, err)
	event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: fqdn, Timestamp: t0.Truncate(time.Second), Reason: "keyCompromise"}
	entry, err := r.signSuccessor(a, head, event)
	require.NoError(t, err)
	a.State, a.RevocationReason, a.Head = dnsidlog.AgentStateRevoked, "keyCompromise", &head
	e := &PendingEntry{FQDN: fqdn, Sequence: 1, Type: dnsidlog.LogEventRevocation, Entry: entry}
	link, _, err := r.headAfter(a, e)
	require.NoError(t, err)
	link.Index = 5

	sink := &recordingSink{}
	r.events = sink
	finished, err := r.advanceHead(context.Background(), e, link, true)
	require.NoError(t, err)
	assert.Equal(t, link, *finished.Head)
	assert.Empty(t, sink.events)

	_, err = r.transition(context.Background(), e.FQDN, func(a *Agent) error { return nil })
	require.NoError(t, err)
	assert.Empty(t, sink.events, "no move, no event")
}

// dropTime removes the time from a text handler's line, so a test can pin
// the rest.
func dropTime(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 && a.Key == slog.TimeKey {
		return slog.Attr{}
	}
	return a
}
