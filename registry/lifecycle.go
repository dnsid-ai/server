package registry

import (
	"context"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// withAgent claims the agent at fqdn, waiting for a call that holds it,
// such as the background append of its ISSUANCE; clears its pending entry
// before an entry of typ, rebuilds a missing chain head from the log, and
// then runs fn. fn's pending reports whether a row of typ is journaled.
func (r *Registry) withAgent(ctx context.Context, fqdn string, typ dnsidlog.LogEventType, fn func(agent *Agent, pending bool) (*Agent, bool, error)) (*Agent, bool, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	if err := r.claimWait(ctx, name); err != nil {
		return nil, false, err
	}
	defer r.release(name)

	pending, err := r.clearPending(ctx, name, typ)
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
	return fn(agent, pending)
}
