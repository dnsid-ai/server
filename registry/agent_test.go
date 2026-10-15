package registry_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/registry"
)

var (
	t0 = time.Date(2026, time.October, 14, 12, 0, 0, 0, time.UTC)
	t1 = t0.Add(time.Minute)
)

type transition struct {
	name     string
	from, to dnsidlog.AgentState
}

// allowed is every transition the table permits. Every other pair of states
// must be refused.
var allowed = []transition{
	{"pending provisions", dnsidlog.AgentStatePending, dnsidlog.AgentStateProvisioning},
	{"provisioning verifies", dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateVerifying},
	{"verifying activates", dnsidlog.AgentStateVerifying, dnsidlog.AgentStateActive},
	{"active retires", dnsidlog.AgentStateActive, dnsidlog.AgentStateRetired},
	{"pending revokes", dnsidlog.AgentStatePending, dnsidlog.AgentStateRevoked},
	{"provisioning revokes", dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateRevoked},
	{"verifying revokes", dnsidlog.AgentStateVerifying, dnsidlog.AgentStateRevoked},
	{"active revokes", dnsidlog.AgentStateActive, dnsidlog.AgentStateRevoked},
}

// reasons is every REVOCATION reason code the specification defines, as
// dnsid-go accepts them.
var reasons = []string{"keyCompromise", "policyViolation", "superseded", "cessationOfOperation"}

func isAllowed(from, to dnsidlog.AgentState) bool {
	return slices.ContainsFunc(allowed, func(tc transition) bool {
		return tc.from == from && tc.to == to
	})
}

// agentIn returns an agent in state s. It builds the agent directly instead
// of walking the lifecycle, so a case does not depend on the transitions it
// tests.
func agentIn(s dnsidlog.AgentState) *registry.Agent {
	return &registry.Agent{FQDN: "agent.example.test", State: s, LastTransitionAt: t0}
}

func TestNewAgent(t *testing.T) {
	a := registry.NewAgent("agent.example.test", t0)
	if a.FQDN != "agent.example.test" {
		t.Errorf("FQDN = %q, want agent.example.test", a.FQDN)
	}
	if a.State != dnsidlog.AgentStatePending {
		t.Errorf("State = %s, want PENDING", a.State)
	}
	if !a.LastTransitionAt.Equal(t0) {
		t.Errorf("LastTransitionAt = %v, want %v", a.LastTransitionAt, t0)
	}
	if a.RevocationReason != "" {
		t.Errorf("RevocationReason = %q, want empty", a.RevocationReason)
	}
}

// TestAgentTransition walks every pair of states and expects exactly the
// allowed table to succeed. Moves to REVOKED go through Revoke, which
// TestAgentRevoke covers the same way.
func TestAgentTransition(t *testing.T) {
	checked := 0
	for _, from := range dnsidlog.AgentStates() {
		for _, to := range dnsidlog.AgentStates() {
			if to == dnsidlog.AgentStateRevoked {
				continue
			}
			checked++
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
				var te *registry.TransitionError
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
	if want := 6 * 5; checked != want {
		t.Errorf("checked %d pairs, want %d", checked, want)
	}
}

func TestAgentTransitionToRevokedNeedsReason(t *testing.T) {
	for _, from := range dnsidlog.AgentStates() {
		t.Run(string(from), func(t *testing.T) {
			a := agentIn(from)
			if err := a.Transition(dnsidlog.AgentStateRevoked, t1); !errors.Is(err, registry.ErrRevocationNeedsReason) {
				t.Fatalf("Transition(REVOKED) from %s: %v, want ErrRevocationNeedsReason", from, err)
			}
			if a.State != from {
				t.Errorf("State = %s after refusal, want %s unchanged", a.State, from)
			}
		})
	}
}

func TestAgentRevoke(t *testing.T) {
	for _, from := range dnsidlog.AgentStates() {
		for _, reason := range reasons {
			t.Run(string(from)+" "+reason, func(t *testing.T) {
				a := agentIn(from)
				err := a.Revoke(reason, t1)
				if isAllowed(from, dnsidlog.AgentStateRevoked) {
					if err != nil {
						t.Fatalf("Revoke from %s: %v, want nil", from, err)
					}
					if a.State != dnsidlog.AgentStateRevoked {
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
				var te *registry.TransitionError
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
	for _, reason := range []string{"", "owner_request", "key_compromise", "KEYCOMPROMISE"} {
		t.Run(reason, func(t *testing.T) {
			a := agentIn(dnsidlog.AgentStateActive)
			if err := a.Revoke(reason, t1); !errors.Is(err, registry.ErrInvalidRevocationReason) {
				t.Fatalf("Revoke(%q): %v, want ErrInvalidRevocationReason", reason, err)
			}
			if a.State != dnsidlog.AgentStateActive {
				t.Errorf("State = %s after refusal, want ACTIVE unchanged", a.State)
			}
			if a.RevocationReason != "" {
				t.Errorf("RevocationReason = %q after refusal, want empty", a.RevocationReason)
			}
		})
	}
}

func TestAgentLifecycleWalk(t *testing.T) {
	a := registry.NewAgent("agent.example.test", t0)
	steps := []dnsidlog.AgentState{
		dnsidlog.AgentStateProvisioning,
		dnsidlog.AgentStateVerifying,
		dnsidlog.AgentStateActive,
		dnsidlog.AgentStateRetired,
	}
	for i, to := range steps {
		if err := a.Transition(to, t0.Add(time.Duration(i+1)*time.Minute)); err != nil {
			t.Fatalf("step %d to %s: %v", i, to, err)
		}
	}
	var te *registry.TransitionError
	if err := a.Revoke("keyCompromise", t1); !errors.As(err, &te) {
		t.Errorf("Revoke after RETIRED: %v, want *TransitionError", err)
	}
}

func TestTransitionErrorMessage(t *testing.T) {
	err := &registry.TransitionError{From: dnsidlog.AgentStateRetired, To: dnsidlog.AgentStateActive}
	if got, want := err.Error(), "registry: transition RETIRED to ACTIVE refused"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}
