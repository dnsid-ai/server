package registry

import (
	"context"
	"fmt"
	"slices"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Get returns the agent named fqdn. The name is normalised first, so a
// caller can spell it as it likes. It
// returns ErrInvalidDomain for a name that is not a DNS name and
// ErrAgentNotFound for one the store does not hold.
func (r *Registry) Get(ctx context.Context, fqdn string) (*Agent, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	return r.store.GetAgent(ctx, name)
}

// Status returns the agent named fqdn with its pending entries in
// sequence order, for the status route. It returns Get's errors and the
// journal's.
func (r *Registry) Status(ctx context.Context, fqdn string) (*Agent, []*PendingEntry, error) {
	agent, err := r.Get(ctx, fqdn)
	if err != nil {
		return nil, nil, err
	}
	queue, err := r.journal.Pending(ctx, agent.FQDN)
	if err != nil {
		return nil, nil, err
	}
	if agent, err = r.headSince(ctx, agent, issuanceQueued(queue)); err != nil {
		return nil, nil, err
	}
	return agent, queue, nil
}

// headSince returns agent read again when it had no head and no queued
// ISSUANCE, and has a head now: its ISSUANCE finished after it was read,
// since a finish stores the head before its row leaves the journal.
// Otherwise it returns agent, whose state the caller decides from; once
// REVOKED, an agent cannot gain an ISSUANCE.
func (r *Registry) headSince(ctx context.Context, agent *Agent, issuing bool) (*Agent, error) {
	if agent.Head != nil || issuing {
		return agent, nil
	}
	again, err := r.store.GetAgent(ctx, agent.FQDN)
	if err != nil {
		return nil, err
	}
	if again.Head == nil {
		return agent, nil
	}
	return again, nil
}

// issuanceQueued reports whether queue holds an ISSUANCE.
func issuanceQueued(queue []*PendingEntry) bool {
	return slices.ContainsFunc(queue, func(e *PendingEntry) bool { return e.Type == dnsidlog.LogEventIssuance })
}
