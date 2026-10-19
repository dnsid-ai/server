package registry

import (
	"context"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Get returns the agent named fqdn and, while the agent is PROVISIONING,
// the challenge it has to answer; the challenge is nil in every other
// state. The name is normalised first, so a caller may spell it as it
// likes. It returns ErrInvalidDomain for a name that is not a DNS name and
// ErrAgentNotFound for one the store does not hold. The agent and the
// challenge are read in one transaction, so they belong to the same
// moment.
func (r *Registry) Get(ctx context.Context, fqdn string) (*Agent, *Challenge, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	var (
		agent     *Agent
		challenge *Challenge
	)
	err = r.store.InTransaction(ctx, func(tx Store) error {
		var err error
		if agent, err = tx.GetAgent(ctx, name); err != nil {
			return err
		}
		if agent.State != dnsidlog.AgentStateProvisioning {
			return nil
		}
		challenge, err = tx.GetChallenge(ctx, name)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return agent, challenge, nil
}
