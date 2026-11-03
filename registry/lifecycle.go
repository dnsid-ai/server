package registry

import (
	"context"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// withProjectedAgent claims the agent at fqdn, waiting for a call that
// holds it, such as the background append of its ISSUANCE; reads it and
// its queue, rebuilds a missing chain head from the log, and runs fn with
// the agent projected through its queue and the queue. It writes nothing
// for the queue: resume makes those moves. Apart from that rebuild, which
// only an agent stored before chain heads needs, nothing waits on the log
// before fn decides.
func (r *Registry) withProjectedAgent(ctx context.Context, fqdn string, fn func(agent *Agent, queue []*PendingEntry) (*Agent, bool, error)) (*Agent, bool, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	if err := r.claimWait(ctx, name); err != nil {
		return nil, false, err
	}
	defer r.release(name)

	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, false, err
	}
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, false, err
	}
	if agent.Head == nil && agent.Issuance != nil && agent.Issuance.State == IssuanceAccepted {
		if agent, err = r.restoreHead(ctx, agent); err != nil {
			return nil, false, err
		}
	}
	projected, err := project(agent, queue)
	if err != nil {
		return nil, false, err
	}
	return fn(projected, queue)
}
