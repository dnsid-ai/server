package registry

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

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

// address is the agent's address record as published: the record type
// and its value in presentation form, both derived from the external
// URL's host.
type address struct {
	typ, value string
}

// host is the external URL's host when it is a DNS name, which no agent
// may take since the API is served there, and empty when it is an IP
// literal, which no agent's name can be.
func (a address) host() string {
	if a.typ != "CNAME" {
		return ""
	}
	return strings.TrimSuffix(a.value, ".")
}

// addressFor reads the host of the external URL as an address record: an
// IPv4 literal gives an A record, an IPv6 literal an AAAA, and a name a
// CNAME to the name made absolute.
func addressFor(externalURL string) (address, error) {
	u, err := url.Parse(externalURL)
	if err != nil {
		return address{}, err
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return address{"A", v4.String()}, nil
		}
		return address{"AAAA", ip.String()}, nil
	}
	name, err := dnsid.NormalizeFQDN(host)
	if err != nil {
		return address{}, fmt.Errorf("host %q is neither an IP address nor a DNS name: %w", host, err)
	}
	return address{"CNAME", name + "."}, nil
}

// Records returns the records the registry publishes for agent: the
// signed TXT record at _dnsid.<fqdn> and the address record at the
// agent's own name, pointing at the external URL's host, both absolute
// and with RecordTTL. An error means the record could not be signed.
func (r *Registry) Records(agent *Agent) ([]Record, error) {
	value, err := r.SignedRecord(agent)
	if err != nil {
		return nil, err
	}
	const ttl = RecordTTL * time.Second
	return []Record{
		{Name: RecordName(agent.FQDN), Type: "TXT", TTL: ttl, Value: value},
		{Name: agent.FQDN + ".", Type: r.address.typ, TTL: ttl, Value: r.address.value},
	}, nil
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
// the state and DNS change together or not at all, and then emits the
// transition's event. An agent from before streams gets one first,
// so the records it republishes carry a full log reference. It returns
// the agent as stored, ErrInvalidDomain, ErrAgentNotFound, move's error
// as it is, or the provider's error wrapped. Activation goes through
// here, and revoke, cancel and retire will.
func (r *Registry) transition(ctx context.Context, fqdn string, move func(*Agent) error) (*Agent, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	var (
		agent *Agent
		from  dnsidlog.AgentState
	)
	err = r.store.InTransaction(ctx, func(tx Store) error {
		var err error
		if agent, err = tx.GetAgent(ctx, name); err != nil {
			return err
		}
		from = agent.State
		if err := assignStream(agent); err != nil {
			return err
		}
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
	if from != agent.State {
		r.emit(ctx, eventFor(agent, from))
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
