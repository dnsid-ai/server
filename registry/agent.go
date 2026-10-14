package registry

import "time"

// Agent is a managed or self-managed agent as the registry tracks it. The
// FQDN identifies it; the rest is its place in the lifecycle.
type Agent struct {
	// FQDN is the agent's own name, where its _dnsid record and operational
	// key live.
	FQDN string

	// State is the agent's current spec state.
	State State

	// LastTransitionAt is when State was last set, which the status service
	// reports alongside the state.
	LastTransitionAt time.Time

	// RevocationReason is set once the agent is REVOKED and empty otherwise.
	RevocationReason RevocationReason
}

// NewAgent returns an agent at fqdn in PENDING as of now.
func NewAgent(fqdn string, now time.Time) *Agent {
	return &Agent{
		FQDN:             fqdn,
		State:            StatePending,
		LastTransitionAt: now,
	}
}

// Transition moves the agent to the state to as of now, if the transition
// table allows it. A move to REVOKED is refused with
// ErrRevocationNeedsReason; Revoke carries the reason the specification
// requires. On refusal the agent is unchanged.
func (a *Agent) Transition(to State, now time.Time) error {
	if to == StateRevoked {
		return ErrRevocationNeedsReason
	}
	return a.move(to, now)
}

// Revoke moves the agent to REVOKED as of now with the given reason, if the
// agent is in a non-terminal state and the reason is one the specification
// defines. On refusal the agent is unchanged.
func (a *Agent) Revoke(reason RevocationReason, now time.Time) error {
	if !reason.Valid() {
		return ErrInvalidRevocationReason
	}
	if err := a.move(StateRevoked, now); err != nil {
		return err
	}
	a.RevocationReason = reason
	return nil
}

func (a *Agent) move(to State, now time.Time) error {
	if !CanTransition(a.State, to) {
		return &TransitionError{From: a.State, To: to}
	}
	a.State = to
	a.LastTransitionAt = now
	return nil
}
