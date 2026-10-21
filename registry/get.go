package registry

import (
	"context"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Get returns the agent named fqdn and, while the agent is PROVISIONING,
// the challenge it has to answer; the challenge is nil in every other
// state. The name is normalised first, so a caller can spell it as it
// likes. It returns ErrInvalidDomain for a name that is not a DNS name and
// ErrAgentNotFound for one the store does not hold. The agent and the
// challenge are read in one transaction, so they are one consistent
// read.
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
		a, err := tx.GetAgent(ctx, name)
		if err != nil {
			return err
		}
		agent = a
		if a.State != dnsidlog.AgentStateProvisioning {
			return nil
		}
		c, err := tx.GetChallenge(ctx, name)
		if err != nil {
			return err
		}
		challenge = c
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return agent, challenge, nil
}
