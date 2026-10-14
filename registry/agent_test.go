package registry

import (
	"errors"
	"testing"
	"time"
)

var (
	t0 = time.Date(2026, time.October, 14, 12, 0, 0, 0, time.UTC)
	t1 = t0.Add(time.Minute)
)

// agentIn returns an agent whose state is s, by construction rather than by
// walking the lifecycle, so each case starts from exactly what it names.
func agentIn(s State) *Agent {
	return &Agent{FQDN: "agent.example.test", State: s, LastTransitionAt: t0}
}

func TestNewAgent(t *testing.T) {
	a := NewAgent("agent.example.test", t0)
	if a.FQDN != "agent.example.test" {
		t.Errorf("FQDN = %q, want agent.example.test", a.FQDN)
	}
	if a.State != StatePending {
		t.Errorf("State = %s, want PENDING", a.State)
	}
	if !a.LastTransitionAt.Equal(t0) {
		t.Errorf("LastTransitionAt = %v, want %v", a.LastTransitionAt, t0)
	}
	if a.RevocationReason != "" {
		t.Errorf("RevocationReason = %q, want empty", a.RevocationReason)
	}
}

func TestAgentTransition(t *testing.T) {
	for _, from := range States() {
		for _, to := range States() {
			if to == StateRevoked {
				continue // Transition never revokes; see TestAgentTransitionToRevokedNeedsReason.
			}
			t.Run(string(from)+" to "+string(to), func(t *testing.T) {
				a := agentIn(from)
				err := a.Transition(to, t1)
				if isAllowed(from, to) {
					if err != nil {
						t.Fatalf("Transition(%s) from %s: %v, want nil", to, from, err)
					}
					if a.State != to {
						t.Errorf("State = %s, want %s", a.State, to)
					}
					if !a.LastTransitionAt.Equal(t1) {
						t.Errorf("LastTransitionAt = %v, want %v", a.LastTransitionAt, t1)
					}
					return
				}
				var te *TransitionError
				if !errors.As(err, &te) {
					t.Fatalf("Transition(%s) from %s: %v, want *TransitionError", to, from, err)
				}
				if te.From != from || te.To != to {
					t.Errorf("TransitionError = {%s %s}, want {%s %s}", te.From, te.To, from, to)
				}
				if a.State != from {
					t.Errorf("State = %s after refusal, want %s unchanged", a.State, from)
				}
				if !a.LastTransitionAt.Equal(t0) {
					t.Errorf("LastTransitionAt = %v after refusal, want %v unchanged", a.LastTransitionAt, t0)
				}
			})
		}
	}
}

func TestAgentTransitionToRevokedNeedsReason(t *testing.T) {
	for _, from := range States() {
		t.Run(string(from), func(t *testing.T) {
			a := agentIn(from)
			if err := a.Transition(StateRevoked, t1); !errors.Is(err, ErrRevocationNeedsReason) {
				t.Fatalf("Transition(REVOKED) from %s: %v, want ErrRevocationNeedsReason", from, err)
			}
			if a.State != from {
				t.Errorf("State = %s after refusal, want %s unchanged", a.State, from)
			}
		})
	}
}

func TestAgentRevoke(t *testing.T) {
	for _, from := range States() {
		for _, reason := range RevocationReasons() {
			t.Run(string(from)+" "+string(reason), func(t *testing.T) {
				a := agentIn(from)
				err := a.Revoke(reason, t1)
				if isAllowed(from, StateRevoked) {
					if err != nil {
						t.Fatalf("Revoke from %s: %v, want nil", from, err)
					}
					if a.State != StateRevoked {
						t.Errorf("State = %s, want REVOKED", a.State)
					}
					if a.RevocationReason != reason {
						t.Errorf("RevocationReason = %q, want %q", a.RevocationReason, reason)
					}
					if !a.LastTransitionAt.Equal(t1) {
						t.Errorf("LastTransitionAt = %v, want %v", a.LastTransitionAt, t1)
					}
					return
				}
				var te *TransitionError
				if !errors.As(err, &te) {
					t.Fatalf("Revoke from %s: %v, want *TransitionError", from, err)
				}
				if a.State != from {
					t.Errorf("State = %s after refusal, want %s unchanged", a.State, from)
				}
				if a.RevocationReason != "" {
					t.Errorf("RevocationReason = %q after refusal, want empty", a.RevocationReason)
				}
			})
		}
	}
}

func TestAgentRevokeInvalidReason(t *testing.T) {
	for _, reason := range []RevocationReason{"", "owner_request", "KEYCOMPROMISE"} {
		t.Run(string(reason), func(t *testing.T) {
			a := agentIn(StateActive)
			if err := a.Revoke(reason, t1); !errors.Is(err, ErrInvalidRevocationReason) {
				t.Fatalf("Revoke(%q): %v, want ErrInvalidRevocationReason", reason, err)
			}
			if a.State != StateActive {
				t.Errorf("State = %s after refusal, want ACTIVE unchanged", a.State)
			}
			if a.RevocationReason != "" {
				t.Errorf("RevocationReason = %q after refusal, want empty", a.RevocationReason)
			}
		})
	}
}

func TestAgentLifecycleWalk(t *testing.T) {
	a := NewAgent("agent.example.test", t0)
	for i, to := range []State{StateProvisioning, StateVerifying, StateActive, StateRetired} {
		at := t0.Add(time.Duration(i+1) * time.Minute)
		if err := a.Transition(to, at); err != nil {
			t.Fatalf("step %d to %s: %v", i, to, err)
		}
	}
	if !a.State.Terminal() {
		t.Errorf("State = %s, want terminal", a.State)
	}
	if err := a.Revoke(ReasonKeyCompromise, t1); err == nil {
		t.Error("Revoke after RETIRED: nil, want refusal")
	}
}
