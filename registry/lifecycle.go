package registry

import (
	"context"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// withAgent runs fn for the agent at fqdn with the agent claimed, its
// pending entry cleared before an entry of typ, and a missing chain head
// rebuilt from the log; pending reports a row of typ still journaled.
func (r *Registry) withAgent(ctx context.Context, fqdn string, typ dnsidlog.LogEventType, fn func(agent *Agent, pending bool) (*Agent, bool, error)) (*Agent, bool, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	if !r.claim(name) {
		return nil, false, fmt.Errorf("%w: %s", ErrEntryBusy, name)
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
