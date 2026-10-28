package registry

import "context"

// List returns the agents whose FQDN sorts after after, in FQDN order, at
// most limit of them; the empty string starts at the first agent and a
// limit of zero or less means every agent. The name is not normalised:
// it is a cursor's content, and one the store does not hold starts at
// the next name.
func (r *Registry) List(ctx context.Context, after string, limit int) ([]*Agent, error) {
	return r.store.ListAgents(ctx, after, limit)
}
