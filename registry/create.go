package registry

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ErrInvalidDomain reports a requested domain that is not a valid DNS
// name. The error wraps dnsid-go's reason.
var ErrInvalidDomain = errors.New("registry: invalid domain")

// ErrDomainOutsideZone reports a requested domain that is not strictly
// below the managed zone. A managed agent lives under the zone and
// nowhere else.
var ErrDomainOutsideZone = errors.New("registry: domain is not under the managed zone")

// ErrInvalidCapabilitiesURL reports a capabilities URL the record cannot
// carry: not an absolute https URL, with userinfo or a fragment, or with
// a byte a TXT tag value cannot hold. The error wraps the reason.
var ErrInvalidCapabilitiesURL = errors.New("registry: invalid capabilities URL")

// CreateRequest is what a caller gives to register a managed agent.
type CreateRequest struct {
	// Domain is the name the caller asks for, which must be under the
	// managed zone. Empty means the registry assigns one.
	Domain string
	// Name is an optional display name. Metadata only.
	Name string
	// CapabilitiesURL is an optional HTTPS URL to the agent's capabilities
	// document, published in the record's cu tag.
	CapabilitiesURL string
	// OperationalKey is the agent's operational public key, parsed and
	// checked by ParseOperationalKey. Required: the challenge is verified
	// against it.
	OperationalKey OperationalKey
}

// Sizes of the random values Create draws: the nonce an agent signs, and
// the label the registry assigns when the caller names no domain.
const (
	nonceBytes = 32
	labelBytes = 8
)

// Create registers a managed agent (ADR 0001): it validates the request,
// stores the agent in PENDING, issues its challenge and moves it to
// PROVISIONING, all in one transaction, so an agent is never visible
// without a challenge to answer. It returns the agent as stored and the
// challenge. It returns ErrAgentExists when the name is taken,
// ErrInvalidDomain or ErrDomainOutsideZone for the domain,
// ErrInvalidCapabilitiesURL for the URL, and ErrInvalidOperationalKey
// when the request carries no key.
func (r *Registry) Create(ctx context.Context, req CreateRequest) (*Agent, *Challenge, error) {
	fqdn, err := r.domain(req.Domain)
	if err != nil {
		return nil, nil, err
	}
	if err := checkCapabilitiesURL(req.CapabilitiesURL); err != nil {
		return nil, nil, err
	}
	if req.OperationalKey.IsZero() {
		return nil, nil, fmt.Errorf("%w: no key", ErrInvalidOperationalKey)
	}
	nonce, err := r.nonce()
	if err != nil {
		return nil, nil, err
	}

	now := r.now()
	agent := NewAgent(fqdn, now)
	agent.Name = req.Name
	agent.CapabilitiesURL = req.CapabilitiesURL
	agent.OperationalKey = req.OperationalKey
	challenge := &Challenge{FQDN: fqdn, Nonce: nonce, ExpiresAt: now.Add(r.challengeTTL)}

	err = r.store.InTransaction(ctx, func(tx Store) error {
		if err := tx.CreateAgent(ctx, agent); err != nil {
			return err
		}
		if err := tx.CreateChallenge(ctx, challenge); err != nil {
			return err
		}
		if err := agent.Transition(dnsidlog.AgentStateProvisioning, now); err != nil {
			return err
		}
		return tx.UpdateAgent(ctx, agent)
	})
	if err != nil {
		return nil, nil, err
	}
	return agent, challenge, nil
}

// domain returns the agent's FQDN: the requested domain, normalised and
// checked to be under the zone, or a fresh label under the zone when none
// was requested.
func (r *Registry) domain(requested string) (string, error) {
	if requested == "" {
		var b [labelBytes]byte
		if _, err := io.ReadFull(r.rand, b[:]); err != nil {
			return "", fmt.Errorf("registry: assigning a name: %w", err)
		}
		// The zone was normalised at construction; the name built on it
		// is checked again, since the label may push it past the limit.
		// That is the operator's zone at fault, not the request, so the
		// error is not ErrInvalidDomain.
		fqdn, err := dnsid.NormalizeFQDN(hex.EncodeToString(b[:]) + "." + r.zone)
		if err != nil {
			return "", fmt.Errorf("registry: assigning a name under %s: %w", r.zone, err)
		}
		return fqdn, nil
	}
	fqdn, err := dnsid.NormalizeFQDN(requested)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	if !strings.HasSuffix(fqdn, "."+r.zone) {
		return "", fmt.Errorf("%w: %s is not under %s", ErrDomainOutsideZone, fqdn, r.zone)
	}
	return fqdn, nil
}

// checkCapabilitiesURL returns ErrInvalidCapabilitiesURL unless raw is
// empty or a URL the signed record can carry and a verifier will fetch:
// absolute https with a host, no userinfo, no fragment, and only the
// bytes a TXT tag value allows (printable ASCII, no ';'). The URL is
// stored as sent; it is a pointer, not something to normalise. Whether
// it answers is the reader's concern, not the registry's.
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

// nonce draws a challenge nonce: 256 bits as base64url text without
// padding, which is also the form the agent signs.
func (r *Registry) nonce() (string, error) {
	var b [nonceBytes]byte
	if _, err := io.ReadFull(r.rand, b[:]); err != nil {
		return "", fmt.Errorf("registry: issuing a challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
