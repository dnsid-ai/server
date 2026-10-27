package registry

import (
	"context"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Event describes one transition of an agent: the state it left, the
// state it entered and when. The registry hands it to the
// TransitionObserver and keeps no copy (ADR 0006).
type Event struct {
	// FQDN is the agent that moved.
	FQDN string

	// From and To are the spec states the transition left and entered.
	From, To dnsidlog.AgentState

	// At is when the transition happened: the agent's LastTransitionAt
	// as it was set.
	At time.Time

	// RevocationReason is the specification's reason code when To is
	// REVOKED, and empty otherwise.
	RevocationReason string
}

// LogEventType is the transparency log entry the transition calls for:
// ISSUANCE on entering ACTIVE, REVOCATION on entering REVOKED and
// RETIREMENT on entering RETIRED. It is empty for a transition with no
// entry, such as registration.
func (e Event) LogEventType() dnsidlog.LogEventType {
	switch e.To {
	case dnsidlog.AgentStateActive:
		return dnsidlog.LogEventIssuance
	case dnsidlog.AgentStateRevoked:
		return dnsidlog.LogEventRevocation
	case dnsidlog.AgentStateRetired:
		return dnsidlog.LogEventRetirement
	default:
		return ""
	}
}

// TransitionObserver is told of every transition, registration
// included, so that an importer can log or export the agent's history.
// It is optional: with none, the registry records nothing beyond the
// agent's current state.
type TransitionObserver interface {
	// OnTransition runs inside the store transaction that commits the
	// transition, after the agent is written and before its records are
	// published. An error rolls the transition back, so an observer that
	// must not block a transition returns nil. Writes through tx commit
	// with the transition; an observer does no network I/O while the
	// transaction is open.
	OnTransition(ctx context.Context, tx Store, e Event) error
}

// observe tells the observer, if there is one, of the agent's move from
// the state from into the state it is in now.
func (r *Registry) observe(ctx context.Context, tx Store, agent *Agent, from dnsidlog.AgentState) error {
	if r.observer == nil {
		return nil
	}
	e := Event{FQDN: agent.FQDN, From: from, To: agent.State, At: agent.LastTransitionAt}
	if agent.State == dnsidlog.AgentStateRevoked {
		e.RevocationReason = agent.RevocationReason
	}
	return r.observer.OnTransition(ctx, tx, e)
}
