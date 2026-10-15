package registry

import (
	"errors"
	"testing"
	"time"
)

// registerOnly registers alice and returns her name, leaving her in
// PROVISIONING with a challenge.
func registerOnly(t *testing.T, r *Registry) string {
	t.Helper()
	_, key := ed25519JWK(t)
	agent, _, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return agent.FQDN
}

func TestRevoke(t *testing.T) {
	later := testNow.Add(time.Minute)
	tests := []struct {
		name     string
		setup    func(t *testing.T, r *Registry) string
		fqdn     string // "" means the agent setup made
		reason   RevocationReason
		wantErr  error
		wantFrom State
	}{
		{"active agent", activate, "", ReasonKeyCompromise, nil, StateActive},
		{"provisioning agent", registerOnly, "", ReasonPolicyViolation, nil, StateProvisioning},
		{"name is normalised", activate, "ALICE.agents.example.test.", ReasonSuperseded, nil, StateActive},
		{"unknown agent", activate, "nobody.agents.example.test", ReasonKeyCompromise, ErrNotFound, ""},
		{"not a name", activate, "not a name", ReasonKeyCompromise, ErrNotFound, ""},
		{"invalid reason", activate, "", RevocationReason("because"), ErrRevocationReason, ""},
		{"empty reason", activate, "", "", ErrRevocationReason, ""},
		{"already revoked", func(t *testing.T, r *Registry) string {
			fqdn := activate(t, r)
			if _, err := r.Revoke(t.Context(), fqdn, ReasonKeyCompromise, "op"); err != nil {
				t.Fatal(err)
			}
			return fqdn
		}, "", ReasonKeyCompromise, ErrTransition, ""},
		{"retired", func(t *testing.T, r *Registry) string {
			fqdn := activate(t, r)
			a, err := r.Store.Agent(t.Context(), fqdn)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Transition(StateRetired, testNow); err != nil {
				t.Fatal(err)
			}
			if err := r.Store.UpdateAgent(t.Context(), a); err != nil {
				t.Fatal(err)
			}
			return fqdn
		}, "", ReasonKeyCompromise, ErrTransition, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRegistry(t)
			obs := &recorder{store: r.store()}
			r.Observer = obs
			fqdn := tt.setup(t, r)
			before, err := r.Store.Agent(t.Context(), fqdn)
			if err != nil {
				t.Fatal(err)
			}
			seen := len(obs.events)
			r.Now = func() time.Time { return later }
			if tt.fqdn != "" {
				fqdn = tt.fqdn
			}
			agent, err := r.Revoke(t.Context(), fqdn, tt.reason, "operator")
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Revoke = %v, want %v", err, tt.wantErr)
				}
				after, err := r.Store.Agent(t.Context(), before.FQDN)
				if err != nil {
					t.Fatal(err)
				}
				if after.State != before.State || after.RevocationReason != before.RevocationReason || !after.UpdatedAt.Equal(before.UpdatedAt) {
					t.Fatalf("a refused Revoke changed the agent: %+v, was %+v", after, before)
				}
				if len(obs.events) != seen {
					t.Fatalf("a refused Revoke told the observer")
				}
				return
			}
			if err != nil {
				t.Fatalf("Revoke: %v", err)
			}
			if agent.State != StateRevoked || agent.RevocationReason != tt.reason || !agent.LastTransitionAt.Equal(later) {
				t.Fatalf("agent = %+v, want REVOKED with %s at %v", agent, tt.reason, later)
			}
			stored, err := r.Store.Agent(t.Context(), agent.FQDN)
			if err != nil {
				t.Fatal(err)
			}
			if stored.State != StateRevoked || stored.RevocationReason != tt.reason {
				t.Fatalf("stored = %+v", stored)
			}
			if _, err := r.Store.Challenge(t.Context(), agent.FQDN); !errors.Is(err, ErrNotFound) {
				t.Fatalf("challenge after revoke = %v, want gone", err)
			}
			events, err := r.Events(t.Context(), agent.FQDN, 0, 1)
			if err != nil || len(events) != 1 {
				t.Fatalf("Events = %v, %v", events, err)
			}
			e := events[0]
			if e.Type != EventRevocation || e.From != tt.wantFrom || e.To != StateRevoked || e.Reason != tt.reason || e.Actor != "operator" || !e.At.Equal(later) {
				t.Fatalf("event = %+v", e)
			}
			if len(obs.events) != seen+1 || obs.events[seen].Seq != e.Seq || !obs.committed[seen] {
				t.Fatalf("observer saw %+v (committed %v)", obs.events, obs.committed)
			}
		})
	}
}

func TestCancel(t *testing.T) {
	later := testNow.Add(time.Minute)
	tests := []struct {
		name    string
		setup   func(t *testing.T, r *Registry) string
		fqdn    string
		wantErr error
	}{
		{"provisioning agent", registerOnly, "", nil},
		{"name is normalised", registerOnly, "ALICE.agents.example.test.", nil},
		{"active agent", activate, "", ErrTransition},
		{"unknown agent", registerOnly, "nobody.agents.example.test", ErrNotFound},
		{"already cancelled", func(t *testing.T, r *Registry) string {
			fqdn := registerOnly(t, r)
			if _, err := r.Cancel(t.Context(), fqdn, "op"); err != nil {
				t.Fatal(err)
			}
			return fqdn
		}, "", ErrTransition},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRegistry(t)
			fqdn := tt.setup(t, r)
			r.Now = func() time.Time { return later }
			if tt.fqdn != "" {
				fqdn = tt.fqdn
			}
			agent, err := r.Cancel(t.Context(), fqdn, "operator")
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Cancel = %v, want %v", err, tt.wantErr)
				}
				var te *TransitionError
				if errors.As(err, &te) && te.To != StateRevoked {
					t.Fatalf("TransitionError = %+v, want To REVOKED", te)
				}
				return
			}
			if err != nil {
				t.Fatalf("Cancel: %v", err)
			}
			if agent.State != StateRevoked || agent.RevocationReason != ReasonCessationOfOperation || !agent.LastTransitionAt.Equal(later) {
				t.Fatalf("agent = %+v, want REVOKED with cessationOfOperation", agent)
			}
			if _, err := r.Store.Challenge(t.Context(), agent.FQDN); !errors.Is(err, ErrNotFound) {
				t.Fatalf("challenge after cancel = %v, want gone", err)
			}
			if _, challenge, err := r.Lookup(t.Context(), agent.FQDN); err != nil || challenge != nil {
				t.Fatalf("Lookup after cancel = challenge %v, %v", challenge, err)
			}
			events, err := r.Events(t.Context(), agent.FQDN, 0, 1)
			if err != nil || len(events) != 1 || events[0].Type != EventRevocation || events[0].Reason != ReasonCessationOfOperation || events[0].From != StateProvisioning {
				t.Fatalf("Events = %+v, %v", events, err)
			}
		})
	}
}

func TestRejectRecordsRevocation(t *testing.T) {
	r := newRegistry(t)
	obs := &recorder{store: r.store()}
	r.Observer = obs
	fqdn := registerOnly(t, r)
	agent, err := r.Reject(t.Context(), fqdn, "admin")
	if err != nil {
		t.Fatalf("Reject: %v", err)
	}
	if agent.State != StateRevoked || agent.RevocationReason != ReasonPolicyViolation {
		t.Fatalf("agent = %+v", agent)
	}
	events, err := r.Events(t.Context(), fqdn, 0, 1)
	if err != nil || len(events) != 1 {
		t.Fatalf("Events = %v, %v", events, err)
	}
	e := events[0]
	if e.Type != EventRevocation || e.From != StateProvisioning || e.To != StateRevoked || e.Reason != ReasonPolicyViolation || e.Actor != "admin" {
		t.Fatalf("event = %+v", e)
	}
	if len(obs.events) != 2 || obs.events[1].Seq != e.Seq {
		t.Fatalf("observer saw %+v", obs.events)
	}
	if _, err := r.Store.Challenge(t.Context(), fqdn); !errors.Is(err, ErrNotFound) {
		t.Fatalf("challenge after reject = %v, want gone", err)
	}
}

func TestRetire(t *testing.T) {
	later := testNow.Add(time.Minute)
	tests := []struct {
		name    string
		setup   func(t *testing.T, r *Registry) string
		fqdn    string
		wantErr error
	}{
		{"active agent", activate, "", nil},
		{"name is normalised", activate, "ALICE.agents.example.test.", nil},
		{"provisioning agent", registerOnly, "", ErrTransition},
		{"revoked agent", func(t *testing.T, r *Registry) string {
			fqdn := activate(t, r)
			if _, err := r.Revoke(t.Context(), fqdn, ReasonKeyCompromise, "op"); err != nil {
				t.Fatal(err)
			}
			return fqdn
		}, "", ErrTransition},
		{"unknown agent", activate, "nobody.agents.example.test", ErrNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRegistry(t)
			obs := &recorder{store: r.store()}
			r.Observer = obs
			fqdn := tt.setup(t, r)
			seen := len(obs.events)
			r.Now = func() time.Time { return later }
			if tt.fqdn != "" {
				fqdn = tt.fqdn
			}
			agent, err := r.Retire(t.Context(), fqdn, "operator")
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Retire = %v, want %v", err, tt.wantErr)
				}
				var te *TransitionError
				if errors.As(err, &te) && te.To != StateRetired {
					t.Fatalf("TransitionError = %+v, want To RETIRED", te)
				}
				if len(obs.events) != seen {
					t.Fatal("a refused Retire told the observer")
				}
				return
			}
			if err != nil {
				t.Fatalf("Retire: %v", err)
			}
			if agent.State != StateRetired || agent.RevocationReason != "" || !agent.LastTransitionAt.Equal(later) {
				t.Fatalf("agent = %+v, want RETIRED at %v", agent, later)
			}
			events, err := r.Events(t.Context(), agent.FQDN, 0, 1)
			if err != nil || len(events) != 1 {
				t.Fatalf("Events = %v, %v", events, err)
			}
			e := events[0]
			if e.Type != EventRetirement || e.From != StateActive || e.To != StateRetired || e.Reason != "" || e.Actor != "operator" || !e.At.Equal(later) {
				t.Fatalf("event = %+v", e)
			}
			if len(obs.events) != seen+1 || obs.events[seen].Seq != e.Seq {
				t.Fatalf("observer saw %+v", obs.events)
			}

			// Retiring again changes nothing and records nothing.
			r.Now = func() time.Time { return later.Add(time.Minute) }
			again, err := r.Retire(t.Context(), fqdn, "operator")
			if err != nil {
				t.Fatalf("second Retire: %v", err)
			}
			if again.State != StateRetired || !again.LastTransitionAt.Equal(later) || !again.UpdatedAt.Equal(later) {
				t.Fatalf("second Retire changed the agent: %+v", again)
			}
			if events, _ := r.Events(t.Context(), agent.FQDN, 0, 0); len(events) != 3 {
				t.Fatalf("second Retire recorded an event: %d events", len(events))
			}
			if len(obs.events) != seen+1 {
				t.Fatal("second Retire told the observer")
			}
			if _, err := r.Revoke(t.Context(), fqdn, ReasonKeyCompromise, "op"); !errors.Is(err, ErrTransition) {
				t.Fatalf("Revoke after Retire = %v, want ErrTransition", err)
			}
		})
	}
}
