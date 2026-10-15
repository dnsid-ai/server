package registry

import (
	"context"
	"errors"
	"testing"
)

func TestEventTypes(t *testing.T) {
	want := []EventType{EventRegistration, EventIssuance, EventKeyRotation, EventRevocation, EventRetirement, EventMigration}
	got := EventTypes()
	if len(got) != len(want) {
		t.Fatalf("EventTypes() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] || !got[i].Valid() {
			t.Errorf("EventTypes()[%d] = %q, want %q and valid", i, got[i], want[i])
		}
	}
	if EventType("ACTIVATION").Valid() || EventType("").Valid() {
		t.Error("an unknown event type is valid")
	}
}

// recorder is an Observer that remembers what it was told and whether the
// event was already visible in the store when it was told.
type recorder struct {
	store     Store
	events    []*Event
	committed []bool
}

func (o *recorder) Observe(ctx context.Context, agent *Agent, event *Event) {
	o.events = append(o.events, event)
	stored, err := o.store.Events(ctx, agent.FQDN, 0, 0)
	o.committed = append(o.committed, err == nil && len(stored) > 0 && stored[0].Seq == event.Seq)
}

// activate registers alice and answers her challenge, returning the
// registry and her name.
func activate(t *testing.T, r *Registry) string {
	t.Helper()
	priv, key := ed25519JWK(t)
	agent, challenge, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key, Actor: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.AnswerChallenge(t.Context(), agent.FQDN, challenge.Nonce, signNonce(priv, challenge.Nonce)); err != nil {
		t.Fatal(err)
	}
	return agent.FQDN
}

func TestEventsRecordRegistrationAndIssuance(t *testing.T) {
	r := newRegistry(t)
	obs := &recorder{store: r.store()}
	r.Observer = obs
	fqdn := activate(t, r)

	events, err := r.Events(t.Context(), fqdn, 0, 0)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("Events = %d events, want registration and issuance", len(events))
	}
	issuance, registration := events[0], events[1]
	if issuance.Type != EventIssuance || issuance.From != StateProvisioning || issuance.To != StateActive || issuance.Actor != fqdn || !issuance.At.Equal(testNow) {
		t.Errorf("newest event = %+v, want ISSUANCE PROVISIONING to ACTIVE by the agent", issuance)
	}
	if registration.Type != EventRegistration || registration.From != StatePending || registration.To != StateProvisioning || registration.Actor != "operator" || !registration.At.Equal(testNow) {
		t.Errorf("oldest event = %+v, want REGISTRATION PENDING to PROVISIONING by the operator", registration)
	}
	if issuance.Seq <= registration.Seq {
		t.Errorf("Seq order = %d then %d, want the issuance above the registration", registration.Seq, issuance.Seq)
	}
	if len(obs.events) != 2 || obs.events[0].Type != EventRegistration || obs.events[1].Type != EventIssuance {
		t.Fatalf("observer saw %+v, want the registration then the issuance", obs.events)
	}
	for i, committed := range obs.committed {
		if !committed {
			t.Errorf("observer was told of event %d before it was committed", i)
		}
	}
}

func TestEventsRefusedTransitionRecordsNothing(t *testing.T) {
	r := newRegistry(t)
	obs := &recorder{store: r.store()}
	r.Observer = obs
	_, key := ed25519JWK(t)
	otherPriv, _ := ed25519JWK(t)
	agent, challenge, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.AnswerChallenge(t.Context(), agent.FQDN, challenge.Nonce, signNonce(otherPriv, challenge.Nonce)); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("AnswerChallenge with the wrong key = %v", err)
	}
	events, err := r.Events(t.Context(), agent.FQDN, 0, 0)
	if err != nil || len(events) != 1 {
		t.Fatalf("Events after a refused answer = %v, %v; want only the registration", events, err)
	}
	if len(obs.events) != 1 {
		t.Fatalf("observer saw %d events, want 1", len(obs.events))
	}
}

func TestEventsPaging(t *testing.T) {
	r := newRegistry(t)
	fqdn := activate(t, r)
	first, err := r.Events(t.Context(), fqdn, 0, 1)
	if err != nil || len(first) != 1 || first[0].Type != EventIssuance {
		t.Fatalf("Events(0, 1) = %v, %v; want the issuance", first, err)
	}
	second, err := r.Events(t.Context(), fqdn, first[0].Seq, 1)
	if err != nil || len(second) != 1 || second[0].Type != EventRegistration {
		t.Fatalf("Events(before, 1) = %v, %v; want the registration", second, err)
	}
	last, err := r.Events(t.Context(), fqdn, second[0].Seq, 1)
	if err != nil || len(last) != 0 {
		t.Fatalf("Events past the oldest = %v, %v; want none", last, err)
	}
}

func TestEventsUnknownAgent(t *testing.T) {
	r := newRegistry(t)
	for _, fqdn := range []string{"nobody.agents.example.test", "not a name"} {
		if _, err := r.Events(t.Context(), fqdn, 0, 0); !errors.Is(err, ErrNotFound) {
			t.Errorf("Events(%q) = %v, want ErrNotFound", fqdn, err)
		}
	}
}

func TestEventsNameIsNormalised(t *testing.T) {
	r := newRegistry(t)
	activate(t, r)
	events, err := r.Events(t.Context(), "ALICE.agents.example.test.", 0, 0)
	if err != nil || len(events) != 2 {
		t.Fatalf("Events with an unnormalised name = %v, %v", events, err)
	}
}

func TestEventsCancelledContext(t *testing.T) {
	r := newRegistry(t)
	fqdn := activate(t, r)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.Events(ctx, fqdn, 0, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("Events with a cancelled context = %v", err)
	}
}
