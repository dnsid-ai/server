package registry

import (
	"context"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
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
// sequence order, for the status route. The queue is read first, since a
// row leaves only after the store holds its finish, and Get reads no
// journal. It returns Get's errors and the journal's.
func (r *Registry) Status(ctx context.Context, fqdn string) (*Agent, []*PendingEntry, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	return agent, queue, nil
}
