package registry

import (
	"context"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// List returns the agents whose FQDN sorts after after, in FQDN order, at
// most limit of them; the empty string starts at the first agent and a
// limit of zero or less means every agent. The name is not normalised:
// it is a cursor's content, and one the store does not hold starts at
// the next name. issuing holds the FQDNs whose ISSUANCE is in the
// journal, read before the agents as Status does. It returns the
// journal's and the store's errors.
func (r *Registry) List(ctx context.Context, after string, limit int) (agents []*Agent, issuing map[string]bool, err error) {
	pending, err := r.journal.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	issuing = make(map[string]bool)
	for _, e := range pending {
		if e.Type == dnsidlog.LogEventIssuance {
			issuing[e.FQDN] = true
		}
	}
	if agents, err = r.store.ListAgents(ctx, after, limit); err != nil {
		return nil, nil, err
	}
	return agents, issuing, nil
}
