package registry

import (
	"errors"
	"testing"
	"time"
)

// allowed is the transition table the specification defines, written out in
// full so the test does not share code with the implementation.
var allowed = map[State][]State{
	StatePending:      {StateProvisioning, StateRevoked},
	StateProvisioning: {StateVerifying, StateRevoked},
	StateVerifying:    {StateActive, StateRevoked},
	StateActive:       {StateRetired, StateRevoked},
	StateRetired:      nil,
	StateRevoked:      nil,
}

func isAllowed(from, to State) bool {
	for _, s := range allowed[from] {
		if s == to {
			return true
		}
	}
	return false
}

func TestStates(t *testing.T) {
	want := []State{StatePending, StateProvisioning, StateVerifying, StateActive, StateRetired, StateRevoked}
	got := States()
	if len(got) != len(want) {
		t.Fatalf("States() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("States()[%d] = %s, want %s", i, got[i], want[i])
		}
		if !got[i].Valid() {
			t.Errorf("%s.Valid() = false", got[i])
		}
	}
	if State("").Valid() || State("ready").Valid() {
		t.Error("an unknown state reports Valid")
	}
	for _, s := range want {
		wantTerminal := s == StateRetired || s == StateRevoked
		if s.Terminal() != wantTerminal {
			t.Errorf("%s.Terminal() = %v, want %v", s, s.Terminal(), wantTerminal)
		}
	}
}

func TestCanTransition(t *testing.T) {
	states := append(States(), State(""), State("READY"))
	for _, from := range states {
		for _, to := range states {
			if got, want := CanTransition(from, to), isAllowed(from, to); got != want {
				t.Errorf("CanTransition(%q, %q) = %v, want %v", from, to, got, want)
			}
		}
	}
}

func TestAgentTransition(t *testing.T) {
	created := time.Date(2026, 10, 15, 9, 0, 0, 0, time.UTC)
	now := created.Add(time.Minute)

	for _, from := range States() {
		for _, to := range States() {
			if to == StateRevoked {
				continue // Revoke has its own table below.
			}
			t.Run(string(from)+"->"+string(to), func(t *testing.T) {
				a := &Agent{FQDN: "agent.example.test", State: from, CreatedAt: created, UpdatedAt: created, LastTransitionAt: created}
				err := a.Transition(to, now)
				if !isAllowed(from, to) {
					assertRefused(t, err, from, to)
					if a.State != from || !a.LastTransitionAt.Equal(created) {
						t.Fatalf("refused transition changed the agent: %+v", a)
					}
					return
				}
				if err != nil {
					t.Fatalf("Transition(%s) = %v, want nil", to, err)
				}
				if a.State != to {
					t.Fatalf("State = %s, want %s", a.State, to)
				}
				if !a.LastTransitionAt.Equal(now) || !a.UpdatedAt.Equal(now) {
					t.Fatalf("timestamps not advanced: %+v", a)
				}
				if !a.CreatedAt.Equal(created) {
					t.Fatalf("CreatedAt changed to %v", a.CreatedAt)
				}
			})
		}
	}

	t.Run("REVOKED needs Revoke", func(t *testing.T) {
		a := &Agent{FQDN: "agent.example.test", State: StateActive}
		err := a.Transition(StateRevoked, now)
		if !errors.Is(err, ErrRevocationReason) {
			t.Fatalf("Transition(REVOKED) = %v, want ErrRevocationReason", err)
		}
		if a.State != StateActive {
			t.Fatalf("State = %s, want ACTIVE", a.State)
		}
	})
}

func TestAgentRevoke(t *testing.T) {
	now := time.Date(2026, 10, 15, 9, 1, 0, 0, time.UTC)

	for _, from := range States() {
		t.Run(string(from)+"->REVOKED", func(t *testing.T) {
			a := &Agent{FQDN: "agent.example.test", State: from}
			err := a.Revoke(ReasonKeyCompromise, now)
			if !isAllowed(from, StateRevoked) {
				assertRefused(t, err, from, StateRevoked)
				if a.State != from || a.RevocationReason != "" {
					t.Fatalf("refused revoke changed the agent: %+v", a)
				}
				return
			}
			if err != nil {
				t.Fatalf("Revoke() = %v, want nil", err)
			}
			if a.State != StateRevoked || a.RevocationReason != ReasonKeyCompromise {
				t.Fatalf("after Revoke: state %s reason %q", a.State, a.RevocationReason)
			}
			if !a.LastTransitionAt.Equal(now) {
				t.Fatalf("LastTransitionAt = %v, want %v", a.LastTransitionAt, now)
			}
		})
	}

	for _, reason := range []RevocationReason{"", "key_compromise", "KEYCOMPROMISE", "unknown"} {
		t.Run("reason "+string(reason), func(t *testing.T) {
			a := &Agent{FQDN: "agent.example.test", State: StateActive}
			err := a.Revoke(reason, now)
			if !errors.Is(err, ErrRevocationReason) {
				t.Fatalf("Revoke(%q) = %v, want ErrRevocationReason", reason, err)
			}
			if errors.Is(err, ErrTransition) {
				t.Fatalf("Revoke(%q) reported a refused transition", reason)
			}
			if a.State != StateActive {
				t.Fatalf("State = %s, want ACTIVE", a.State)
			}
		})
	}
}

func TestRevocationReasons(t *testing.T) {
	want := []RevocationReason{ReasonKeyCompromise, ReasonPolicyViolation, ReasonSuperseded, ReasonCessationOfOperation}
	got := RevocationReasons()
	if len(got) != len(want) {
		t.Fatalf("RevocationReasons() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("RevocationReasons()[%d] = %s, want %s", i, got[i], want[i])
		}
		if !got[i].Valid() {
			t.Errorf("%s.Valid() = false", got[i])
		}
	}
	if RevocationReason("").Valid() || RevocationReason("key_compromise").Valid() {
		t.Error("an unknown reason reports Valid")
	}
}

// assertRefused checks that err is a refused transition a caller can match
// both as the sentinel and as the typed error, and that the typed error
// names the states involved.
func assertRefused(t *testing.T, err error, from, to State) {
	t.Helper()
	if err == nil {
		t.Fatalf("transition %s to %s succeeded, want refusal", from, to)
	}
	if !errors.Is(err, ErrTransition) {
		t.Fatalf("errors.Is(%v, ErrTransition) = false", err)
	}
	var te *TransitionError
	if !errors.As(err, &te) {
		t.Fatalf("errors.As(%v, *TransitionError) = false", err)
	}
	if te.From != from || te.To != to {
		t.Fatalf("TransitionError = %+v, want from %s to %s", te, from, to)
	}
	if te.FQDN != "agent.example.test" {
		t.Fatalf("TransitionError.FQDN = %q", te.FQDN)
	}
}
