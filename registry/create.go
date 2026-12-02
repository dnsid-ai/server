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
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// ErrInvalidDomain reports a requested domain that is not a valid DNS
// name. The error wraps dnsid-go's reason.
var ErrInvalidDomain = errors.New("registry: invalid domain")

// ErrDomainOutsideZone reports a requested domain that is neither a zone
// the DNS provider holds nor below one. A managed agent lives at or under
// a managed zone and nowhere else.
var ErrDomainOutsideZone = errors.New("registry: no zone this registry holds covers the domain")

// ErrDomainReserved reports a requested domain that is never an agent:
// the entity, whose host serves the entity key document, or the host of
// the external URL, which serves the API. The error names which.
var ErrDomainReserved = errors.New("registry: the domain is reserved")

// ErrApexNeedsAddress reports a requested domain that is a zone the
// provider holds while the external URL's host is a name: the address
// record would be a CNAME, which cannot sit at a zone apex beside the
// SOA and NS (RFC 1034 section 3.6.2). An IP literal as the host is fine.
var ErrApexNeedsAddress = errors.New("registry: an agent at the apex of its zone needs the external URL's host to be an IP address")

// ErrInvalidCapabilitiesURL reports a capabilities URL the record cannot
// carry: not an absolute https URL, with userinfo or a fragment, or with
// a byte a TXT tag value cannot hold. The error wraps the reason.
var ErrInvalidCapabilitiesURL = errors.New("registry: invalid capabilities URL")

// CreateRequest is what a caller gives to register a managed agent.
type CreateRequest struct {
	// FQDN is the name the caller asks for, which must be at or under a
	// zone the DNS provider holds. Empty means the registry assigns one
	// under the default zone.
	FQDN string
	// DisplayName is an optional display name. Metadata only.
	DisplayName string
	// CapabilitiesURL is an optional HTTPS URL to the agent's capabilities
	// document, published in the record's cu tag.
	CapabilitiesURL string
	// OperationalKey is the agent's operational public key, parsed and
	// checked by ParseOperationalKey. Required: it is the key the agent
	// proves it holds by countersigning its ISSUANCE entry.
	OperationalKey OperationalKey
}

// labelBytes is the size of the random label the registry assigns when
// the caller names no domain.
const labelBytes = 8

// Create registers a managed agent (ADR 0001): it validates the request,
// stores the agent in PROVISIONING with its key, its zone and a fresh
// stream, and emits the CREATED event. It writes nothing to DNS: the
// records are published by the resume after its ISSUANCE is journaled.
// The entry is not stored; PreparedIssuance builds it from the agent. The
// agent stays PROVISIONING until the ISSUANCE entry it countersigns
// (Submit) makes it ACTIVE; nothing else moves it there.
//
// A name is free when the store holds no agent there, or its agent is
// REVOKED or RETIRED with nothing left in the pending-entry journal; the
// new agent is then stored beside the ended one. It returns
// ErrAgentExists when the name is not free, ErrEntryBusy when ctx ends
// while another call holds the name, ErrInvalidDomain,
// ErrDomainReserved, ErrDomainOutsideZone or ErrApexNeedsAddress for the
// domain, ErrInvalidCapabilitiesURL for the URL, ErrInvalidOperationalKey
// when the request carries no key or the entity key, which no ISSUANCE
// entry can carry twice, or the store's or the journal's error.
func (r *Registry) Create(ctx context.Context, req CreateRequest) (*Agent, error) {
	agent, err := r.newAgent(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := r.register(ctx, agent); err != nil {
		return nil, err
	}
	return agent, nil
}

// CreateAndPrepare registers a managed agent as Create does and returns
// its status, with nothing queued, and its ISSUANCE entry, the bytes
// PreparedIssuance answers. The
// entry is built before the agent is stored, so a registration that
// fails stores nothing. It returns Create's errors,
// ErrInvalidOperationalKey if the key cannot be included in a valid entry
// (for example, its metadata makes the entry too large), or the signer's error.
func (r *Registry) CreateAndPrepare(ctx context.Context, req CreateRequest) (*AgentStatus, []byte, error) {
	agent, err := r.newAgent(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	entry, err := r.prepareIssuance(ctx, agent, agent.CreatedAt)
	if err != nil {
		return nil, nil, err
	}
	if err := r.register(ctx, agent); err != nil {
		return nil, nil, err
	}
	return r.agentStatus(agent, nil), entry, nil
}

// newAgent validates req and returns the agent it registers, in
// PROVISIONING with a fresh stream, without storing it.
func (r *Registry) newAgent(ctx context.Context, req CreateRequest) (*Agent, error) {
	fqdn, zone, err := r.domain(ctx, req.FQDN)
	if err != nil {
		return nil, err
	}
	if err := checkCapabilitiesURL(req.CapabilitiesURL); err != nil {
		return nil, err
	}
	if req.OperationalKey.IsZero() {
		return nil, fmt.Errorf("%w: no key", ErrInvalidOperationalKey)
	}
	if req.OperationalKey.Public().Equal(r.signer.PublicJWK().Public()) {
		return nil, fmt.Errorf("%w: the key is this registry's entity key", ErrInvalidOperationalKey)
	}

	now := r.stamp()
	agent := NewAgent(fqdn, now)
	agent.Zone = zone
	if agent.StreamID, err = c2sptlog.GenerateStreamID(); err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	agent.DisplayName = req.DisplayName
	agent.CapabilitiesURL = req.CapabilitiesURL
	agent.OperationalKey = req.OperationalKey
	// PENDING to PROVISIONING is the table's first move; the agent is
	// stored already there, since nothing happens to it in between.
	if err := agent.Transition(dnsidlog.AgentStateProvisioning, now); err != nil {
		return nil, err
	}
	return agent, nil
}

// register stores agent if its name is free and emits CREATED once it has
// released the name, so a sink can submit the agent's ISSUANCE.
func (r *Registry) register(ctx context.Context, agent *Agent) error {
	if err := r.insert(ctx, agent); err != nil {
		return err
	}
	r.emit(ctx, eventFor(agent, dnsidlog.AgentStatePending))
	return nil
}

// insert stores agent if its name is free. It holds the name's claim, so
// no resume of the ended agent's rows runs between the journal read and
// the insert.
func (r *Registry) insert(ctx context.Context, agent *Agent) error {
	if err := r.claimWait(ctx, agent.FQDN); err != nil {
		return err
	}
	defer r.release(agent.FQDN)
	queue, err := r.journal.Pending(ctx, agent.FQDN)
	if err != nil {
		return err
	}
	return r.store.InTransaction(ctx, func(tx Store) error {
		current, err := tx.GetAgent(ctx, agent.FQDN)
		switch {
		case errors.Is(err, ErrAgentNotFound):
		case err != nil:
			return err
		case !ended(current.State):
			return fmt.Errorf("%w: an agent named %s already exists", ErrAgentExists, agent.FQDN)
		case len(queue) > 0:
			return fmt.Errorf("%w: the previous registration of %s is still finishing its %s entry; the name frees once that entry is in the log and its DNS records are withdrawn", ErrAgentExists, agent.FQDN, queue[len(queue)-1].Type)
		}
		return tx.CreateAgent(ctx, agent)
	})
}

// domain returns the agent's FQDN and its zone: the requested domain,
// normalised, at or under the first zone the provider holds, or a fresh
// label under the default zone when none was requested. The entity and
// the external URL's host are reserved, and a zone's own name needs that
// host to be an IP literal, since a CNAME cannot sit at the apex.
func (r *Registry) domain(ctx context.Context, requested string) (string, string, error) {
	if requested == "" {
		var b [labelBytes]byte
		if _, err := io.ReadFull(r.rand, b[:]); err != nil {
			return "", "", fmt.Errorf("registry: assigning a name: %w", err)
		}
		// The zone was normalised at construction, but the label can push
		// the name past the limit. The fault is then the operator's zone,
		// so the error is a plain one rather than ErrInvalidDomain.
		fqdn, err := dnsid.NormalizeFQDN(hex.EncodeToString(b[:]) + "." + r.zone)
		if err != nil {
			return "", "", fmt.Errorf("registry: assigning a name under %s: %w", r.zone, err)
		}
		return fqdn, r.zone, nil
	}
	fqdn, err := dnsid.NormalizeFQDN(requested)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	switch fqdn {
	case r.entity:
		return "", "", fmt.Errorf("%w: %s is the entity", ErrDomainReserved, fqdn)
	case r.address.host():
		return "", "", fmt.Errorf("%w: %s is the host of the external URL", ErrDomainReserved, fqdn)
	}
	zone, err := r.zoneOf(ctx, fqdn)
	if err != nil {
		return "", "", err
	}
	if fqdn == zone && r.address.typ == "CNAME" {
		return "", "", fmt.Errorf("%w: %s is the zone and %s is a name, which cannot be a CNAME at the apex", ErrApexNeedsAddress, fqdn, r.address.value)
	}
	return fqdn, zone, nil
}

// zoneOf returns the first of fqdn itself and its parents, longest first,
// down to the top-level label, that the provider holds, or
// ErrDomainOutsideZone. The registry keeps no list of public suffixes: a
// provider that holds test makes agent.example.test a name, and test
// itself.
func (r *Registry) zoneOf(ctx context.Context, fqdn string) (string, error) {
	labels := strings.Split(fqdn, ".")
	for i := range labels {
		candidate := strings.Join(labels[i:], ".")
		held, err := r.zones.hasZone(ctx, candidate)
		if err != nil {
			return "", fmt.Errorf("registry: looking up the zone of %s: %w", fqdn, err)
		}
		if held {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrDomainOutsideZone, fqdn)
}

// checkCapabilitiesURL returns ErrInvalidCapabilitiesURL unless raw is
// empty or a URL the signed record can carry and a verifier can fetch:
// absolute https with a host, no userinfo, no fragment, and only the
// bytes a TXT tag value allows (printable ASCII, no ';'). The registry
// stores the URL as sent, without normalising it, and never fetches it.
func checkCapabilitiesURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCapabilitiesURL, err)
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("%w: must be an absolute https URL", ErrInvalidCapabilitiesURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: must not carry userinfo", ErrInvalidCapabilitiesURL)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%w: must not carry a fragment", ErrInvalidCapabilitiesURL)
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c <= ' ' || c > '~' || c == ';' {
			return fmt.Errorf("%w: byte %#x at %d cannot go in a TXT record", ErrInvalidCapabilitiesURL, c, i)
		}
	}
	return nil
}
