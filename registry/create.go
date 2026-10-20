package registry

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/server/crypto"
)

// ErrInvalidDomain reports a requested domain that is not a valid DNS
// name. The error wraps dnsid-go's reason.
var ErrInvalidDomain = errors.New("registry: invalid domain")

// ErrDomainOutsideZone reports a requested domain that is not strictly
// below the managed zone. A managed agent lives under the zone and
// nowhere else.
var ErrDomainOutsideZone = errors.New("registry: domain is not under the managed zone")

// ErrInvalidOperationalKey reports an operational key the registry cannot
// use: not a JWK, not a public key, not Ed25519, or a point no honest
// signer holds (crypto.CheckPoint). The error wraps the reason.
var ErrInvalidOperationalKey = errors.New("registry: invalid operational key")

// CreateRequest is what a caller gives to register a managed agent.
type CreateRequest struct {
	// Domain is the name the caller asks for, which must be under the
	// managed zone. Empty means the registry assigns one.
	Domain string
	// Name is an optional display name. Metadata only.
	Name string
	// CapabilitiesURL is an optional HTTPS URL to the agent's capabilities
	// document. Metadata only.
	CapabilitiesURL string
	// OperationalKey is the agent's operational public key as a JWK.
	// Required: the challenge is verified against it.
	OperationalKey json.RawMessage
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
// ErrInvalidDomain or ErrDomainOutsideZone for the domain, and
// ErrInvalidOperationalKey for the key.
func (r *Registry) Create(ctx context.Context, req CreateRequest) (*Agent, *Challenge, error) {
	fqdn, err := r.domain(req.Domain)
	if err != nil {
		return nil, nil, err
	}
	key, err := normalizeOperationalKey(req.OperationalKey)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := r.nonce()
	if err != nil {
		return nil, nil, err
	}

	now := r.now()
	agent := NewAgent(fqdn, now)
	agent.Name = req.Name
	agent.CapabilitiesURL = req.CapabilitiesURL
	agent.OperationalKey = key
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
		return hex.EncodeToString(b[:]) + "." + r.zone, nil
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

// nonce draws a challenge nonce: 256 bits as base64url text without
// padding, which is also the form the agent signs.
func (r *Registry) nonce() (string, error) {
	var b [nonceBytes]byte
	if _, err := io.ReadFull(r.rand, b[:]); err != nil {
		return "", fmt.Errorf("registry: issuing a challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ParseOperationalKey returns the Ed25519 public key an agent's
// OperationalKey holds. It is how the challenge answer is verified. It
// returns ErrInvalidOperationalKey when raw is not a public Ed25519 JWK.
func ParseOperationalKey(raw json.RawMessage) (ed25519.PublicKey, error) {
	_, pub, err := parseOperationalKey(raw)
	return pub, err
}

// normalizeOperationalKey checks raw the way ParseOperationalKey does and
// returns the JWK as the registry stores it: re-encoded from the parsed
// key, so what is stored is exactly what was accepted and nothing else.
func normalizeOperationalKey(raw json.RawMessage) (json.RawMessage, error) {
	key, _, err := parseOperationalKey(raw)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	return out, nil
}

func parseOperationalKey(raw json.RawMessage) (jwk.Key, ed25519.PublicKey, error) {
	if len(raw) == 0 {
		return nil, nil, fmt.Errorf("%w: no key", ErrInvalidOperationalKey)
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	if _, private := key.(jwk.OKPPrivateKey); private {
		return nil, nil, fmt.Errorf("%w: the key is private; send the public half", ErrInvalidOperationalKey)
	}
	okp, ok := key.(jwk.OKPPublicKey)
	if !ok || key.KeyType() != jwa.OKP() {
		return nil, nil, fmt.Errorf("%w: key type %s is not OKP", ErrInvalidOperationalKey, key.KeyType())
	}
	if crv, ok := okp.Crv(); !ok || crv != jwa.Ed25519() {
		return nil, nil, fmt.Errorf("%w: curve %s is not Ed25519", ErrInvalidOperationalKey, crv)
	}
	if alg, ok := key.Algorithm(); ok && alg.String() != jwa.EdDSA().String() {
		return nil, nil, fmt.Errorf("%w: alg %s is not EdDSA", ErrInvalidOperationalKey, alg)
	}
	var pub ed25519.PublicKey
	if err := jwk.Export(key, &pub); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("%w: %d-byte key", ErrInvalidOperationalKey, len(pub))
	}
	if err := crypto.CheckPoint(pub); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	return key, pub, nil
}
