package registry

import "context"

// List returns the current agent of each name that sorts after after, in
// FQDN order, at most limit of them, each with its status as Status
// reports it, the journal read first as there. The empty
// string starts at the first agent and a limit of zero or less means every
// agent; a name the store does not hold starts at the next one. It returns
// the journal's and the store's errors.
func (r *Registry) List(ctx context.Context, after string, limit int) ([]*AgentStatus, error) {
	pending, err := r.journal.List(ctx)
	if err != nil {
		return nil, err
	}
	agents, err := r.store.ListAgents(ctx, after, limit)
	if err != nil {
		return nil, err
	}
	queues := make(map[string][]*PendingEntry)
	for _, e := range pending {
		queues[e.FQDN] = append(queues[e.FQDN], e)
	}
	statuses := make([]*AgentStatus, len(agents))
	for i, a := range agents {
		statuses[i] = r.agentStatus(a, queues[a.FQDN])
	}
	return statuses, nil
}
