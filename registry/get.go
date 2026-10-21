package registry

import (
	"context"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// Get returns the agent named fqdn, with its challenge while it has one.
// The name is normalised first, so a caller can spell it as it likes. It
// returns ErrInvalidDomain for a name that is not a DNS name and
// ErrAgentNotFound for one the store does not hold.
func (r *Registry) Get(ctx context.Context, fqdn string) (*Agent, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	return r.store.GetAgent(ctx, name)
}
