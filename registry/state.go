package registry

import (
	"errors"
	"fmt"
)

// State is an agent's spec state, as the status service reports it.
type State string

// The six states the specification defines, in lifecycle order.
const (
	StatePending      State = "PENDING"
	StateProvisioning State = "PROVISIONING"
	StateVerifying    State = "VERIFYING"
	StateActive       State = "ACTIVE"
	StateRetired      State = "RETIRED"
	StateRevoked      State = "REVOKED"
)

// States lists every state in lifecycle order.
func States() []State {
	return []State{
		StatePending,
		StateProvisioning,
		StateVerifying,
		StateActive,
		StateRetired,
		StateRevoked,
	}
}

// transitions is the transition table: the states each state may move to.
// Registration walks PENDING, PROVISIONING, VERIFYING, ACTIVE. An ACTIVE
// agent retires. Any non-terminal state revokes. RETIRED and REVOKED are
// terminal and leave nowhere.
var transitions = map[State][]State{
	StatePending:      {StateProvisioning, StateRevoked},
	StateProvisioning: {StateVerifying, StateRevoked},
	StateVerifying:    {StateActive, StateRevoked},
	StateActive:       {StateRetired, StateRevoked},
	StateRetired:      nil,
	StateRevoked:      nil,
}

// Valid reports whether s is one of the six spec states.
func (s State) Valid() bool {
	_, ok := transitions[s]
	return ok
}

// Terminal reports whether no transition leaves s. RETIRED and REVOKED are
// terminal; an unknown state is not a state at all and reports false.
func (s State) Terminal() bool {
	next, ok := transitions[s]
	return ok && len(next) == 0
}

// CanTransition reports whether the transition table allows from to become
// to. A move to the same state is refused: nothing in the lifecycle repeats.
func CanTransition(from, to State) bool {
	for _, next := range transitions[from] {
		if next == to {
			return true
		}
	}
	return false
}

// TransitionError reports a transition the table refuses.
type TransitionError struct {
	From State
	To   State
}

func (e *TransitionError) Error() string {
	return fmt.Sprintf("registry: transition %s to %s refused", e.From, e.To)
}

// RevocationReason is a reason code the specification defines for a
// REVOCATION event, which the status service reports while the agent is
// REVOKED. The reference contract's owner-facing reasons map onto these
// where the reference API is served, not here.
type RevocationReason string

// The revocation reason codes the specification defines.
const (
	ReasonKeyCompromise        RevocationReason = "keyCompromise"
	ReasonPolicyViolation      RevocationReason = "policyViolation"
	ReasonSuperseded           RevocationReason = "superseded"
	ReasonCessationOfOperation RevocationReason = "cessationOfOperation"
)

// RevocationReasons lists every reason code.
func RevocationReasons() []RevocationReason {
	return []RevocationReason{
		ReasonKeyCompromise,
		ReasonPolicyViolation,
		ReasonSuperseded,
		ReasonCessationOfOperation,
	}
}

// Valid reports whether r is one of the specification's reason codes.
func (r RevocationReason) Valid() bool {
	switch r {
	case ReasonKeyCompromise, ReasonPolicyViolation, ReasonSuperseded, ReasonCessationOfOperation:
		return true
	default:
		return false
	}
}

// ErrInvalidRevocationReason is returned when a revocation carries a reason
// code the specification does not define, including the empty string.
var ErrInvalidRevocationReason = errors.New("registry: invalid revocation reason")

// ErrRevocationNeedsReason is returned when a transition to REVOKED is
// attempted without a reason; use Agent.Revoke instead.
var ErrRevocationNeedsReason = errors.New("registry: revocation needs a reason")
