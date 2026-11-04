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
// journal, read after the agents; a REVOKED agent is read again as
// Status does, the one case where the order decides its status. It returns the journal's and the store's errors.
func (r *Registry) List(ctx context.Context, after string, limit int) (agents []*Agent, issuing map[string]bool, err error) {
	if agents, err = r.store.ListAgents(ctx, after, limit); err != nil {
		return nil, nil, err
	}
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
	for i, a := range agents {
		if a.State != dnsidlog.AgentStateRevoked {
			continue
		}
		if agents[i], err = r.headSince(ctx, a, issuing[a.FQDN]); err != nil {
			return nil, nil, err
		}
	}
	return agents, issuing, nil
}
