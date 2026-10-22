package registry

import (
	"errors"
	"fmt"
	"slices"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// transitions is the transition table: the states each state can move to.
// RETIRED and REVOKED are terminal.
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

// ErrInvalidRevocationReason reports a revocation reason the specification
// does not define. The empty string is one.
var ErrInvalidRevocationReason = errors.New("registry: invalid revocation reason")

// ErrRevocationNeedsReason reports a call to Transition with REVOKED, which
// carries no reason. Revoke does.
var ErrRevocationNeedsReason = errors.New("registry: revocation needs a reason")

// Agent is a managed or self-managed agent as the registry tracks it. The
// FQDN identifies it; the rest is its place in the lifecycle.
type Agent struct {
	// FQDN is the agent's own name, where its _dnsid record and operational
	// key live.
	FQDN string

	// CreatedAt is when the agent was registered. A store keeps the value
	// it was created with and ignores it on update; the reference API
	// reports it as created_at.
	CreatedAt time.Time

	// State is the agent's current spec state.
	State dnsidlog.AgentState

	// LastTransitionAt is when State was last set, which the status service
	// reports alongside the state.
	LastTransitionAt time.Time

	// RevocationReason is the specification's reason code. It is set when
	// the agent is REVOKED and empty otherwise.
	RevocationReason string

	// Name is the display name the caller gave at registration, if any.
	// It is metadata: nothing is published under it.
	Name string

	// CapabilitiesURL is the HTTPS URL of the agent's capabilities
	// document, if the caller gave one. The record carries it as its cu
	// tag.
	CapabilitiesURL string

	// OperationalKey is the agent's current operational public key, the
	// checked JWK the registry accepted. Zero until the agent registers
	// one; Public is the key a challenge answer is verified with.
	OperationalKey OperationalKey

	// Challenge is the challenge Create issued as the agent entered
	// PROVISIONING. It is the answer to give while the agent is there,
	// and once the agent is ACTIVE it is the answer that was accepted,
	// kept so that the same answer sent again is accepted again. Nil for
	// an agent that never had one, and for one that left PROVISIONING
	// another way.
	Challenge *Challenge
}

// NewAgent returns an agent at fqdn in PENDING, created and last
// transitioned at now.
func NewAgent(fqdn string, now time.Time) *Agent {
	return &Agent{
		FQDN:             fqdn,
		CreatedAt:        now,
		State:            dnsidlog.AgentStatePending,
		LastTransitionAt: now,
	}
}

// Transition moves the agent into the given state, if the transition table
// allows it, and records now as the transition time. A move to REVOKED
// returns ErrRevocationNeedsReason: Revoke carries the reason the
// specification requires. A refused call leaves the agent unchanged.
func (a *Agent) Transition(to dnsidlog.AgentState, now time.Time) error {
	if to == dnsidlog.AgentStateRevoked {
		return ErrRevocationNeedsReason
	}
	return a.move(to, now)
}

// Revoke moves the agent to REVOKED with the given reason and records now
// as the transition time. It returns ErrInvalidRevocationReason for a
// reason the specification does not define, and a TransitionError for an
// agent in a terminal state; the reason is checked first, so a call wrong
// in both ways reports the reason. A refused call leaves the agent
// unchanged.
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
