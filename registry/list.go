package registry

import (
	"context"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// List returns the agents whose FQDN sorts after after, in FQDN order, at
// most limit of them, each with its status as Status reports it; the
// empty string starts at the first agent and a limit of zero or less
// means every agent. The name is not normalised: it is a cursor's
// content, and one the store does not hold starts at the next name. The
// journal is read once, after the agents, and a REVOKED agent is read
// again as Status does, the one case where the order decides its status.
// It returns the journal's and the store's errors.
func (r *Registry) List(ctx context.Context, after string, limit int) ([]*AgentStatus, error) {
	agents, err := r.store.ListAgents(ctx, after, limit)
	if err != nil {
		return nil, err
	}
	pending, err := r.journal.List(ctx)
	if err != nil {
		return nil, err
	}
	queues := make(map[string][]*PendingEntry)
	for _, e := range pending {
		queues[e.FQDN] = append(queues[e.FQDN], e)
	}
	statuses := make([]*AgentStatus, len(agents))
	for i, a := range agents {
		queue := queues[a.FQDN]
		if a.State == dnsidlog.AgentStateRevoked {
			if a, err = r.headSince(ctx, a, issuanceQueued(queue)); err != nil {
				return nil, err
			}
		}
		statuses[i] = r.agentStatus(a, queue)
	}
	return statuses, nil
}
