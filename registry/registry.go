package registry

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Registry is the registry role over a Store: it registers agents under
// the managed zone, issues and checks their challenges, and moves them
// through the lifecycle. The HTTP layer calls it and knows nothing of the rules in
// here; it knows nothing of HTTP.
//
// The zero value has no zone and refuses to register, so a program must
// at least set Zone. Every other field has a working default.
type Registry struct {
	// Store keeps the agents and challenges. Nil means a fresh MemoryStore,
	// which is the local profile.
	Store Store
	// Zone is the one managed zone, in the form NormalizeFQDN returns.
	// Every agent's name is below it.
	Zone string
	// ChallengeTTL is how long a challenge can be answered. Zero means
	// DefaultChallengeTTL.
	ChallengeTTL time.Duration
	// Now is the clock. Nil means time.Now. Nothing in the package calls
	// time.Now directly, so a test can set the time.
	Now func() time.Time
}

// DefaultChallengeTTL is how long an agent has to answer its challenge when
// the Registry sets no ChallengeTTL.
const DefaultChallengeTTL = 15 * time.Minute

// ErrNoZone is returned by Register when the Registry has no Zone.
var ErrNoZone = errors.New("no managed zone configured")

// ErrChallengeMismatch is returned when an answer carries no nonce, a nonce
// that is not the agent's outstanding one, or the agent has none.
var ErrChallengeMismatch = errors.New("challenge mismatch")

// ErrChallengeExpired is returned when the nonce is right but its
// challenge can no longer be answered.
var ErrChallengeExpired = errors.New("challenge expired")

// Registration is what a caller asks for when registering an agent.
type Registration struct {
	// Name is the label, or labels, the agent wants below the zone. Empty
	// means the registry assigns one. Domain, when set, must agree.
	Name string
	// Domain is the full name the agent wants, which must be below the
	// zone. Empty means Name decides.
	Domain string
	// OperationalKey is the agent's public key as a JWK document.
	OperationalKey []byte
}

func (r *Registry) store() Store {
	if r.Store == nil {
		r.Store = &MemoryStore{}
	}
	return r.Store
}

func (r *Registry) now() time.Time {
	if r.Now == nil {
		return time.Now()
	}
	return r.Now()
}

func (r *Registry) challengeTTL() time.Duration {
	if r.ChallengeTTL <= 0 {
		return DefaultChallengeTTL
	}
	return r.ChallengeTTL
}

// Register creates the agent as a managed agent of the zone: stored
// PENDING, given a challenge, and moved to PROVISIONING, all in one
// transaction. It returns the agent and the challenge it must answer.
//
// The name is Domain when set, otherwise Name below the zone, otherwise
// one the registry assigns. A name outside the zone, or Name and Domain
// that disagree, match ErrInvalidName; a key that is not a public Ed25519
// or P-256 JWK matches ErrInvalidKey; a name already taken matches
// ErrAlreadyExists.
func (r *Registry) Register(ctx context.Context, reg Registration) (*Agent, *Challenge, error) {
	if r.Zone == "" {
		return nil, nil, fmt.Errorf("registry: %w", ErrNoZone)
	}
	fqdn, err := r.assignName(reg)
	if err != nil {
		return nil, nil, err
	}
	if _, err := parsePublicKey(reg.OperationalKey); err != nil {
		return nil, nil, err
	}
	nonce, err := newNonce()
	if err != nil {
		return nil, nil, err
	}

	now := r.now()
	agent := &Agent{
		FQDN:             fqdn,
		State:            StatePending,
		OperationalKey:   reg.OperationalKey,
		CreatedAt:        now,
		UpdatedAt:        now,
		LastTransitionAt: now,
	}
	challenge := &Challenge{FQDN: fqdn, Nonce: nonce, IssuedAt: now, ExpiresAt: now.Add(r.challengeTTL())}
	err = r.store().InTransaction(ctx, func(tx Tx) error {
		if err := tx.CreateAgent(ctx, agent); err != nil {
			return err
		}
		if err := tx.PutChallenge(ctx, challenge); err != nil {
			return err
		}
		if err := agent.Transition(StateProvisioning, now); err != nil {
			return err
		}
		return tx.UpdateAgent(ctx, agent)
	})
	if err != nil {
		return nil, nil, err
	}
	return agent, challenge, nil
}

// assignName turns the registration's wishes into the agent's FQDN.
func (r *Registry) assignName(reg Registration) (string, error) {
	switch {
	case reg.Domain != "":
		fqdn, err := NormalizeFQDN(reg.Domain)
		if err != nil {
			return "", err
		}
		if !inZone(fqdn, r.Zone) {
			return "", fmt.Errorf("registry: %w: %q is not below the managed zone %q", ErrInvalidName, fqdn, r.Zone)
		}
		if reg.Name != "" {
			name, err := NormalizeFQDN(reg.Name)
			if err != nil {
				return "", err
			}
			if wanted := name + "." + r.Zone; wanted != fqdn {
				return "", fmt.Errorf("registry: %w: name %q and domain %q disagree", ErrInvalidName, reg.Name, fqdn)
			}
		}
		return fqdn, nil
	case reg.Name != "":
		name, err := NormalizeFQDN(reg.Name)
		if err != nil {
			return "", err
		}
		return NormalizeFQDN(name + "." + r.Zone)
	default:
		var b [5]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", fmt.Errorf("registry: assigning a name: %w", err)
		}
		return "agent-" + hex.EncodeToString(b[:]) + "." + r.Zone, nil
	}
}

// newNonce returns 32 random bytes as unpadded base64url, the form the
// agent signs.
func newNonce() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("registry: issuing a challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// Lookup returns the agent with the name and, while it is PROVISIONING,
// the challenge it has yet to answer; the challenge is nil otherwise. An
// unknown name, or one that is not a name at all, matches ErrNotFound.
func (r *Registry) Lookup(ctx context.Context, fqdn string) (*Agent, *Challenge, error) {
	fqdn, err := NormalizeFQDN(fqdn)
	if err != nil {
		return nil, nil, fmt.Errorf("registry: agent %q: %w", fqdn, ErrNotFound)
	}
	var agent *Agent
	var challenge *Challenge
	err = r.store().InTransaction(ctx, func(tx Tx) error {
		agent, err = tx.Agent(ctx, fqdn)
		if err != nil {
			return err
		}
		if agent.State != StateProvisioning {
			return nil
		}
		challenge, err = tx.Challenge(ctx, fqdn)
		if errors.Is(err, ErrNotFound) {
			challenge, err = nil, nil
		}
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return agent, challenge, nil
}

// Reject turns away a registration whose challenge has not been answered:
// the agent moves from PROVISIONING to REVOKED with ReasonPolicyViolation
// and its challenge is withdrawn, in one transaction. The specification
// has no rejected state, so a rejected agent is a revoked one.
//
// An unknown name matches ErrNotFound. An agent not in PROVISIONING
// matches ErrTransition, with the states in the *TransitionError.
func (r *Registry) Reject(ctx context.Context, fqdn string) (*Agent, error) {
	fqdn, err := NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("registry: agent %q: %w", fqdn, ErrNotFound)
	}
	now := r.now()
	var agent *Agent
	err = r.store().InTransaction(ctx, func(tx Tx) error {
		agent, err = tx.Agent(ctx, fqdn)
		if err != nil {
			return err
		}
		if agent.State != StateProvisioning {
			return &TransitionError{FQDN: fqdn, From: agent.State, To: StateRevoked}
		}
		if err := agent.Revoke(ReasonPolicyViolation, now); err != nil {
			return err
		}
		if err := tx.DeleteChallenge(ctx, fqdn); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		return tx.UpdateAgent(ctx, agent)
	})
	if err != nil {
		return nil, err
	}
	return agent, nil
}

// AnswerChallenge checks the agent's answer and, when it is right, moves
// the agent PROVISIONING, VERIFYING, ACTIVE and consumes the challenge, in
// one transaction. A wrong answer leaves the agent as it was, so it can
// answer again until the challenge expires.
//
// An unknown name matches ErrNotFound. An agent not in PROVISIONING matches
// ErrTransition, with the states in the *TransitionError. A nonce that is
// not the outstanding one matches ErrChallengeMismatch, one past its
// expiry ErrChallengeExpired, and a signature that does not verify over
// the nonce under the agent's operational key ErrSignatureInvalid.
func (r *Registry) AnswerChallenge(ctx context.Context, fqdn, nonce string, signature []byte) (*Agent, error) {
	fqdn, err := NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("registry: agent %q: %w", fqdn, ErrNotFound)
	}
	now := r.now()
	var agent *Agent
	err = r.store().InTransaction(ctx, func(tx Tx) error {
		agent, err = tx.Agent(ctx, fqdn)
		if err != nil {
			return err
		}
		if err := agent.Transition(StateVerifying, now); err != nil {
			return err
		}
		challenge, err := tx.Challenge(ctx, fqdn)
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("registry: agent %s has no outstanding challenge: %w", fqdn, ErrChallengeMismatch)
		}
		if err != nil {
			return err
		}
		if nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(challenge.Nonce)) != 1 {
			return fmt.Errorf("registry: agent %s: %w", fqdn, ErrChallengeMismatch)
		}
		if challenge.Expired(now) {
			return fmt.Errorf("registry: agent %s: %w at %s", fqdn, ErrChallengeExpired, challenge.ExpiresAt.UTC().Format(time.RFC3339))
		}
		if err := verifySignature(agent.OperationalKey, []byte(challenge.Nonce), signature); err != nil {
			return err
		}
		if err := tx.DeleteChallenge(ctx, fqdn); err != nil {
			return err
		}
		if err := agent.Transition(StateActive, now); err != nil {
			return err
		}
		return tx.UpdateAgent(ctx, agent)
	})
	if err != nil {
		return nil, err
	}
	return agent, nil
}
