package registry

import (
	"context"
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Retire moves an ACTIVE agent to RETIRED and appends a RETIREMENT after
// the move, pending true while that entry is still journaled; retiring a
// RETIRED agent changes nothing. It returns ErrInvalidDomain,
// ErrAgentNotFound, ErrNoChainHead, a *TransitionError, ErrEntryBusy,
// ErrEntryIndeterminate, ErrLogUnavailable, or the store's or provider's
// error.
func (r *Registry) Retire(ctx context.Context, fqdn string) (agent *Agent, pending bool, err error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	if !r.claim(name) {
		return nil, false, fmt.Errorf("%w: %s", ErrEntryBusy, name)
	}
	defer r.release(name)

	pending, err = r.clearPending(ctx, name, dnsidlog.LogEventRetirement)
	if err != nil {
		return nil, false, err
	}
	agent, err = r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, false, err
	}
	if agent.State == dnsidlog.AgentStateRetired {
		return agent, pending, nil
	}
	if agent.State != dnsidlog.AgentStateActive {
		return nil, false, &TransitionError{From: agent.State, To: dnsidlog.AgentStateRetired}
	}
	if agent.Head == nil && agent.Issuance != nil && agent.Issuance.State == IssuanceAccepted {
		if agent, err = r.restoreHead(ctx, agent); err != nil {
			return nil, false, err
		}
	}
	if agent.Head == nil {
		return nil, false, fmt.Errorf("%w: %s", ErrNoChainHead, name)
	}
	now := r.now().UTC().Truncate(time.Second)
	event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRetirement, Domain: name, Timestamp: now}
	return r.appendAfter(ctx, agent, event, func(a *Agent) error { return a.Transition(dnsidlog.AgentStateRetired, now) })
}
