package registry

import (
	"context"
	"fmt"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Retire moves an ACTIVE agent to RETIRED and appends a RETIREMENT after
// the move, pending true while that entry is still journaled; retiring a
// RETIRED agent changes nothing. It returns ErrInvalidDomain,
// ErrAgentNotFound, ErrNoChainHead, a *TransitionError, ErrEntryBusy when
// ctx ends while it waits for another call on the agent,
// ErrEntryIndeterminate, ErrLogUnavailable, or the store's or provider's
// error.
func (r *Registry) Retire(ctx context.Context, fqdn string) (*Agent, bool, error) {
	return r.withAgent(ctx, fqdn, dnsidlog.LogEventRetirement, func(agent *Agent, pending bool) (*Agent, bool, error) {
		if agent.State == dnsidlog.AgentStateRetired {
			return agent, pending, nil
		}
		if agent.State != dnsidlog.AgentStateActive {
			return nil, false, &TransitionError{From: agent.State, To: dnsidlog.AgentStateRetired}
		}
		if agent.Head == nil {
			return nil, false, fmt.Errorf("%w: %s", ErrNoChainHead, agent.FQDN)
		}
		now := r.now().UTC().Truncate(time.Second)
		event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRetirement, Domain: agent.FQDN, Timestamp: now}
		return r.appendAfter(ctx, agent, event, func(a *Agent) error { return a.Transition(dnsidlog.AgentStateRetired, now) })
	})
}
