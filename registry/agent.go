package registry

import (
	"errors"
	"fmt"
	"slices"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// transitions is the transition table: the states each state may move to.
// Registration walks PENDING, PROVISIONING, VERIFYING, ACTIVE. An ACTIVE
// agent retires. Any non-terminal state revokes. RETIRED and REVOKED are
// terminal and leave nowhere.
var transitions = map[dnsidlog.AgentState][]dnsidlog.AgentState{
	dnsidlog.AgentStatePending:      {dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateRevoked},
	dnsidlog.AgentStateProvisioning: {dnsidlog.AgentStateVerifying, dnsidlog.AgentStateRevoked},
	dnsidlog.AgentStateVerifying:    {dnsidlog.AgentStateActive, dnsidlog.AgentStateRevoked},
	dnsidlog.AgentStateActive:       {dnsidlog.AgentStateRetired, dnsidlog.AgentStateRevoked},
	dnsidlog.AgentStateRetired:      nil,
	dnsidlog.AgentStateRevoked:      nil,
}

// TransitionError reports a transition the table refuses.
type TransitionError struct {
	From dnsidlog.AgentState
	To   dnsidlog.AgentState
}

func (e *TransitionError) Error() string {
	return fmt.Sprintf("registry: transition %s to %s refused", e.From, e.To)
}

// ErrInvalidRevocationReason is returned when a revocation carries a reason
// the specification does not define, including the empty string.
var ErrInvalidRevocationReason = errors.New("registry: invalid revocation reason")

// ErrRevocationNeedsReason is returned when a transition to REVOKED is
// attempted without a reason; use Agent.Revoke instead.
var ErrRevocationNeedsReason = errors.New("registry: revocation needs a reason")

// Agent is a managed or self-managed agent as the registry tracks it. The
// FQDN identifies it; the rest is its place in the lifecycle.
type Agent struct {
	// FQDN is the agent's own name, where its _dnsid record and operational
	// key live.
	FQDN string

	// State is the agent's current spec state.
	State dnsidlog.AgentState

	// LastTransitionAt is when State was last set, which the status service
	// reports alongside the state.
	LastTransitionAt time.Time

	// RevocationReason is the specification's reason code, set once the
	// agent is REVOKED and empty otherwise.
	RevocationReason string
}

// NewAgent returns an agent at fqdn in PENDING as of now.
func NewAgent(fqdn string, now time.Time) *Agent {
	return &Agent{
		FQDN:             fqdn,
		State:            dnsidlog.AgentStatePending,
		LastTransitionAt: now,
	}
}

// Transition moves the agent to the state to as of now, if the transition
// table allows it. A move to REVOKED is refused with
// ErrRevocationNeedsReason; Revoke carries the reason the specification
// requires. On refusal the agent is unchanged.
func (a *Agent) Transition(to dnsidlog.AgentState, now time.Time) error {
	if to == dnsidlog.AgentStateRevoked {
		return ErrRevocationNeedsReason
	}
	return a.move(to, now)
}

// Revoke moves the agent to REVOKED as of now with the given reason, if the
// agent is in a non-terminal state and the reason is one the specification
// defines. On refusal the agent is unchanged.
func (a *Agent) Revoke(reason string, now time.Time) error {
	if !dnsidlog.ValidRevocationReason(reason) {
		return ErrInvalidRevocationReason
	}
	if err := a.move(dnsidlog.AgentStateRevoked, now); err != nil {
		return err
	}
	a.RevocationReason = reason
	return nil
}

func (a *Agent) move(to dnsidlog.AgentState, now time.Time) error {
	if !slices.Contains(transitions[a.State], to) {
		return &TransitionError{From: a.State, To: to}
	}
	a.State = to
	a.LastTransitionAt = now
	return nil
}
