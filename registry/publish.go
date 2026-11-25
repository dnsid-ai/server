// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package registry

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Published reports whether the records of an agent in state belong in
// DNS: PROVISIONING and ACTIVE are published, every other state is not.
// The resume pending process writes DNS to match (sync), so nothing else
// is stored.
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

// transition moves the agent named fqdn with move, Agent.Transition or
// Agent.Revoke on the agent as stored, in one store transaction that
// writes the agent back, and then emits the transition's event. It
// touches only the store and the event sink. It returns the agent as
// stored, ErrInvalidDomain, ErrAgentNotFound, or move's or the store's
// error as it is. Activation, revoke, cancel and retire go through here.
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
		if err := move(agent); err != nil {
			return err
		}
		return tx.UpdateAgent(ctx, agent)
	})
	if err != nil {
		return nil, err
	}
	if from != agent.State {
		r.emit(ctx, eventFor(agent, from))
	}
	return agent, nil
}

// sync puts in DNS what the agent's stored state calls for: its records
// when Published(agent.State), none otherwise. Both provider calls are
// idempotent, so resume repeats sync on every run until it takes. It
// returns the provider's error wrapped.
func (r *Registry) sync(ctx context.Context, agent *Agent) error {
	if !Published(agent.State) {
		if err := r.dns.Remove(ctx, agent.Zone, agent.FQDN); err != nil {
			return fmt.Errorf("registry: withdrawing the records of %s: %w", agent.FQDN, err)
		}
		return nil
	}
	records, err := r.Records(agent)
	if err != nil {
		return err
	}
	if err := r.dns.Publish(ctx, agent.Zone, agent.FQDN, records); err != nil {
		return fmt.Errorf("registry: publishing the records of %s: %w", agent.FQDN, err)
	}
	return nil
}
