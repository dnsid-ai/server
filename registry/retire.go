package registry

import (
	"context"
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Retire moves an ACTIVE agent to RETIRED, withdrawing its records, and
// then appends a RETIREMENT entry to its stream through the journal, as
// Revoke appends a REVOCATION. It returns the agent as it is after the
// retire, and pending true when the RETIREMENT entry is still in the
// journal; the periodic pass appends it. Retiring a RETIRED agent again
// changes nothing and answers the same way. It returns ErrInvalidDomain,
// ErrAgentNotFound, a *TransitionError for an agent that is not ACTIVE,
// ErrEntryBusy while another call writes for the agent,
// ErrEntryIndeterminate when a pending entry cannot be settled,
// ErrLogUnavailable when the log did not answer before anything was
// journaled, or the store's or provider's error.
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
	now := r.now().UTC().Truncate(time.Second)
	event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRetirement, Domain: name, Timestamp: now}
	return r.appendAfter(ctx, agent, event, func(a *Agent) error { return a.Transition(dnsidlog.AgentStateRetired, now) })
}
