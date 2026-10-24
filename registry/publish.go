package registry

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ErrInvalidIngress reports an ingress that is neither an IP address nor
// a DNS name. The error wraps the reason.
var ErrInvalidIngress = errors.New("registry: invalid ingress")

// ErrNotPublished reports a Republish for an agent whose records are
// withdrawn: one in a terminal state.
var ErrNotPublished = errors.New("registry: the agent's records are not published")

// Published reports whether an agent in state has its records in DNS:
// PROVISIONING and ACTIVE are published, every other state is not. The
// transition and the publication land together, so the state is the
// record of it and nothing else is stored.
func Published(state dnsidlog.AgentState) bool {
	return state == dnsidlog.AgentStateProvisioning || state == dnsidlog.AgentStateActive
}

// ingress is the configured ingress target as the address record
// carries it: the record type and its value in presentation form. The
// zero value means no address record.
type ingress struct {
	typ, value string
}

// parseIngress reads an ingress target: an IPv4 address gives an A
// record, an IPv6 address an AAAA, and a DNS name a CNAME to the name
// made absolute.
func parseIngress(raw string) (ingress, error) {
	if ip := net.ParseIP(raw); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return ingress{"A", v4.String()}, nil
		}
		return ingress{"AAAA", ip.String()}, nil
	}
	name, err := dnsid.NormalizeFQDN(raw)
	if err != nil {
		return ingress{}, fmt.Errorf("%w: %q is neither an IP address nor a DNS name: %w", ErrInvalidIngress, raw, err)
	}
	return ingress{"CNAME", name + "."}, nil
}

// Ingress is the configured ingress target as the address record carries
// it: an IP address, a DNS name made absolute, or empty when no address
// record is published.
func (r *Registry) Ingress() string { return r.ingress.value }

// Records returns the records the registry publishes for agent: the
// signed TXT record at _dnsid.<fqdn> and, when an ingress is configured,
// the address record at the agent's own name, both absolute and with
// RecordTTL. An error means the record could not be signed.
func (r *Registry) Records(agent *Agent) ([]Record, error) {
	value, err := r.SignedRecord(agent)
	if err != nil {
		return nil, err
	}
	const ttl = RecordTTL * time.Second
	records := []Record{{Name: RecordName(agent.FQDN), Type: "TXT", TTL: ttl, Value: value}}
	if r.ingress.typ != "" {
		records = append(records, Record{Name: agent.FQDN + ".", Type: r.ingress.typ, TTL: ttl, Value: r.ingress.value})
	}
	return records, nil
}

// Republish puts the agent's records in DNS again and returns them as
// published. It runs inside a store transaction, so it cannot cross a
// transition of the same agent. It returns ErrInvalidDomain for a name
// that is not a DNS name, ErrAgentNotFound for one the store does not
// hold, and ErrNotPublished for an agent whose records are withdrawn.
func (r *Registry) Republish(ctx context.Context, fqdn string) ([]Record, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	var records []Record
	err = r.store.InTransaction(ctx, func(tx Store) error {
		agent, err := tx.GetAgent(ctx, name)
		if err != nil {
			return err
		}
		if !Published(agent.State) {
			return fmt.Errorf("%w: %s is %s", ErrNotPublished, agent.FQDN, agent.State)
		}
		if records, err = r.Records(agent); err != nil {
			return err
		}
		if err := r.dns.Update(ctx, agent.Zone, agent.FQDN, records); err != nil {
			return fmt.Errorf("registry: republishing the records of %s: %w", agent.FQDN, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return records, nil
}

// transition moves the agent named fqdn with move, Agent.Transition or
// Agent.Revoke on the agent as stored, in one store transaction that
// writes the agent back and then publishes or withdraws its records, so
// the state and DNS change together or not at all. It returns the agent
// as stored, ErrInvalidDomain, ErrAgentNotFound, move's error as it is,
// or the provider's error wrapped. Slice 5's revoke, cancel and retire
// and step 7.3's activation go through here.
func (r *Registry) transition(ctx context.Context, fqdn string, move func(*Agent) error) (*Agent, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	var agent *Agent
	err = r.store.InTransaction(ctx, func(tx Store) error {
		var err error
		if agent, err = tx.GetAgent(ctx, name); err != nil {
			return err
		}
		from := agent.State
		if err := move(agent); err != nil {
			return err
		}
		if err := tx.UpdateAgent(ctx, agent); err != nil {
			return err
		}
		return r.publish(ctx, agent, from)
	})
	if err != nil {
		return nil, err
	}
	return agent, nil
}

// publish puts the agent's records in DNS as its move from the state
// from says: Publish on entering a published state, Update on moving
// between two, Remove on leaving one, and nothing between two
// unpublished states. The state decides, not the provider's sentinels:
// a sentinel then means the store and DNS disagree, which is an error
// the operator should see rather than one the registry papers over.
func (r *Registry) publish(ctx context.Context, agent *Agent, from dnsidlog.AgentState) error {
	was, is := Published(from), Published(agent.State)
	switch {
	case !was && is:
		records, err := r.Records(agent)
		if err != nil {
			return err
		}
		if err := r.dns.Publish(ctx, agent.Zone, agent.FQDN, records); err != nil {
			return fmt.Errorf("registry: publishing the records of %s: %w", agent.FQDN, err)
		}
	case was && is:
		records, err := r.Records(agent)
		if err != nil {
			return err
		}
		if err := r.dns.Update(ctx, agent.Zone, agent.FQDN, records); err != nil {
			return fmt.Errorf("registry: republishing the records of %s: %w", agent.FQDN, err)
		}
	case was && !is:
		if err := r.dns.Remove(ctx, agent.Zone, agent.FQDN); err != nil {
			return fmt.Errorf("registry: withdrawing the records of %s: %w", agent.FQDN, err)
		}
	}
	return nil
}
