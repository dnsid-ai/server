package registry

import (
	"context"
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Event records one transition of an agent: the state it left, the state
// it entered and when. The reference API and the transparency log each
// name an event in their own vocabulary, and both derive it from the
// transition here, so nothing is stored twice.
type Event struct {
	// Sequence is the store's number for the event, assigned by
	// AppendEvent and increasing in the order appended, across every
	// agent. Zero until the event is stored.
	Sequence int64

	// FQDN is the agent the event belongs to.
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
// entry, such as registration. Steps 5.5 and 5.7 append the entries.
func (e *Event) LogEventType() dnsidlog.LogEventType {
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

// eventFor is the event of the agent's move from the state from into the
// state it is in now.
func eventFor(agent *Agent, from dnsidlog.AgentState) *Event {
	e := &Event{FQDN: agent.FQDN, From: from, To: agent.State, At: agent.LastTransitionAt}
	if agent.State == dnsidlog.AgentStateRevoked {
		e.RevocationReason = agent.RevocationReason
	}
	return e
}

// Events returns the events of the agent named fqdn with a sequence
// number greater than after, oldest first, at most limit of them; a
// limit of zero or less means all. The name is normalised first. It
// returns ErrInvalidDomain for a name that is not a DNS name and
// ErrAgentNotFound for one the store does not hold.
func (r *Registry) Events(ctx context.Context, fqdn string, after int64, limit int) ([]*Event, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	return r.store.ListEvents(ctx, name, after, limit)
}
