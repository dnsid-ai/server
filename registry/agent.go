// Package registry is the domain of the DNSid registry role: the agent, its
// lifecycle states and the transitions between them, and the Store the rest
// of the server keeps agents in. It has no HTTP in it and imports nothing
// else of this module.
package registry

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// State is an agent's lifecycle state as the DNSid specification names it.
// It is what the status service reports and what the transition table is
// written in terms of.
type State string

// The six lifecycle states, in lifecycle order.
const (
	// StatePending is an agent that has been requested and nothing else.
	StatePending State = "PENDING"
	// StateProvisioning is an agent whose record is published and whose
	// challenge is outstanding (ADR 0001).
	StateProvisioning State = "PROVISIONING"
	// StateVerifying is an agent whose challenge answer is being checked.
	StateVerifying State = "VERIFYING"
	// StateActive is a live, verifiable agent. Only this state passes
	// verification.
	StateActive State = "ACTIVE"
	// StateRetired is an agent ended in good standing. Terminal.
	StateRetired State = "RETIRED"
	// StateRevoked is an agent ended with a RevocationReason. Terminal.
	StateRevoked State = "REVOKED"
)

var states = []State{StatePending, StateProvisioning, StateVerifying, StateActive, StateRetired, StateRevoked}

// States returns the six lifecycle states in lifecycle order.
func States() []State { return slices.Clone(states) }

func (s State) String() string { return string(s) }

// Valid reports whether s is one of the six lifecycle states.
func (s State) Valid() bool { return slices.Contains(states, s) }

// Terminal reports whether no transition leaves s.
func (s State) Terminal() bool { return s == StateRetired || s == StateRevoked }

// RevocationReason is the reason code a REVOKED agent carries. The codes
// are the REVOCATION reasons of the DNSid draft, which the status service
// reports and the lifecycle log records. They are not the reasons the
// SDK's revoke request sends; the HTTP layer maps those onto these.
type RevocationReason string

// The REVOCATION reason codes.
const (
	// ReasonKeyCompromise means the operational key can no longer be trusted,
	// and neither can anything it signed.
	ReasonKeyCompromise RevocationReason = "keyCompromise"
	// ReasonPolicyViolation means the accountable entity withdrew the agent
	// for breaking its policy.
	ReasonPolicyViolation RevocationReason = "policyViolation"
	// ReasonSuperseded means another identity replaces this one.
	ReasonSuperseded RevocationReason = "superseded"
	// ReasonCessationOfOperation means the agent stopped operating.
	ReasonCessationOfOperation RevocationReason = "cessationOfOperation"
)

var revocationReasons = []RevocationReason{ReasonKeyCompromise, ReasonPolicyViolation, ReasonSuperseded, ReasonCessationOfOperation}

// RevocationReasons returns every REVOCATION reason code.
func RevocationReasons() []RevocationReason { return slices.Clone(revocationReasons) }

func (r RevocationReason) String() string { return string(r) }

// Valid reports whether r is one of the REVOCATION reason codes.
func (r RevocationReason) Valid() bool { return slices.Contains(revocationReasons, r) }

// Key is one operational key of an agent: the public JWK as the agent
// gave it, which the JWKS serves in its published form, and when it
// became the agent's current key.
type Key struct {
	// JWK is the public key as a JWK document.
	JWK []byte
	// Since is when the key became current: registration for the first
	// key, the rotation for every later one.
	Since time.Time
}

// Agent is one registered agent. The fields are what the state machine,
// registration, the record and the log need.
type Agent struct {
	// FQDN is the agent's name and its identity in the Store.
	FQDN string
	// State is the current lifecycle state.
	State State
	// OperationalKey is the agent's current operational key, the one its
	// JWKS serves and that signs for it.
	OperationalKey Key
	// KeyHistory is every operational key the agent had before, oldest
	// first, each current from its Since until the next key's. Kept so
	// what an old key signed can still be placed; the JWKS serves none
	// of them.
	KeyHistory []Key
	// SelfManaged is true for an agent that hosts its own operational key
	// on its own name, outside the managed zone; the registry verifies the
	// key by fetching it from there rather than serving it. False, the
	// zero value, is a managed agent, the main path.
	SelfManaged bool
	// RevocationReason is set when State is REVOKED and empty otherwise.
	RevocationReason RevocationReason
	// LogStream is the opaque identifier of the agent's lifecycle stream
	// in the transparency log, the fragment of its record's lr tag.
	// Assigned at registration, one per identity instance.
	LogStream string
	// LogHead is where that stream ends: how many entries it holds and
	// which one is latest. The zero value is an empty stream.
	LogHead LogHead
	// CreatedAt is when the agent was registered.
	CreatedAt time.Time
	// UpdatedAt is when any field last changed.
	UpdatedAt time.Time
	// LastTransitionAt is when State last changed. The status service
	// reports it.
	LastTransitionAt time.Time
}

// transitions is the table of allowed state changes: the happy path
// PENDING, PROVISIONING, VERIFYING, ACTIVE; retirement from ACTIVE; and
// revocation from any non-terminal state.
var transitions = map[State][]State{
	StatePending:      {StateProvisioning, StateRevoked},
	StateProvisioning: {StateVerifying, StateRevoked},
	StateVerifying:    {StateActive, StateRevoked},
	StateActive:       {StateRetired, StateRevoked},
}

// CanTransition reports whether the table allows moving from one state to
// the other. An unknown state has no transitions in either direction.
func CanTransition(from, to State) bool { return slices.Contains(transitions[from], to) }

// ErrTransition is the sentinel every refused transition matches with
// errors.Is. The error itself is a *TransitionError.
var ErrTransition = errors.New("transition not allowed")

// ErrRevocationReason is returned when a revocation carries no valid
// reason code, or when Transition is asked for REVOKED instead of Revoke.
var ErrRevocationReason = errors.New("invalid revocation reason")

// TransitionError is a refused transition. It matches ErrTransition.
type TransitionError struct {
	FQDN string
	From State
	To   State
}

func (e *TransitionError) Error() string {
	return fmt.Sprintf("registry: agent %s: transition from %s to %s not allowed", e.FQDN, e.From, e.To)
}

// Is makes every *TransitionError match ErrTransition.
func (e *TransitionError) Is(target error) bool { return target == ErrTransition }

// Transition moves the agent to the given state at the given time if the
// table allows it, and leaves the agent untouched otherwise. Use Revoke for
// REVOKED, since that state needs a reason.
func (a *Agent) Transition(to State, now time.Time) error {
	if to == StateRevoked {
		return fmt.Errorf("registry: agent %s: %w: revoke needs a reason", a.FQDN, ErrRevocationReason)
	}
	return a.transition(to, now)
}

// Revoke moves the agent to REVOKED with the given reason at the given
// time if the table allows it, and leaves the agent untouched otherwise.
func (a *Agent) Revoke(reason RevocationReason, now time.Time) error {
	if !reason.Valid() {
		return fmt.Errorf("registry: agent %s: %w: %q", a.FQDN, ErrRevocationReason, reason)
	}
	if err := a.transition(StateRevoked, now); err != nil {
		return err
	}
	a.RevocationReason = reason
	return nil
}

func (a *Agent) transition(to State, now time.Time) error {
	if !CanTransition(a.State, to) {
		return &TransitionError{FQDN: a.FQDN, From: a.State, To: to}
	}
	a.State = to
	a.LastTransitionAt = now
	a.UpdatedAt = now
	return nil
}
