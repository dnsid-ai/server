package registry

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/crypto"
)

// ErrNonceMismatch reports an answer whose nonce is not the agent's
// challenge: another value or an empty one. The caller reads the status
// route for the current challenge.
var ErrNonceMismatch = errors.New("registry: nonce is not the agent's challenge")

// ErrChallengeExpired reports an answer that arrived after the challenge
// stopped being answerable. Nothing re-issues a challenge yet.
var ErrChallengeExpired = errors.New("registry: challenge expired")

// ErrInvalidSignature reports a signature that is not base64url text or
// does not verify over the nonce with the agent's operational key. The
// error wraps the reason.
var ErrInvalidSignature = errors.New("registry: invalid signature")

// ErrNoChallenge reports a PROVISIONING agent with no challenge, which
// Create never produces: the registry's own fault, not the caller's.
var ErrNoChallenge = errors.New("registry: agent is PROVISIONING with no challenge")

// AnswerChallenge is the proof of key possession (ADR 0001): the agent
// named fqdn answers its challenge with the nonce and the base64url
// Ed25519 signature over the nonce's bytes by its operational key. A
// right answer moves the agent PROVISIONING to VERIFYING to ACTIVE and
// clears the challenge, all in one transaction, so a failure anywhere
// leaves the agent as it was, and returns the agent as stored.
//
// The refusals, in the order they are checked: ErrInvalidDomain for a
// name that is not a DNS name, ErrAgentNotFound for one the store does
// not hold, a *TransitionError for an agent that is not PROVISIONING and
// so has no challenge to answer, ErrNonceMismatch, ErrChallengeExpired
// and ErrInvalidSignature. A nonce is answered at most once with no
// consume step of its own: only a PROVISIONING agent accepts an answer,
// a right answer leaves PROVISIONING, every challenge is a fresh nonce,
// and the Store serialises transactions on one agent, so of two right
// answers at the same moment the second finds the agent ACTIVE and gets
// the TransitionError.
func (r *Registry) AnswerChallenge(ctx context.Context, fqdn, nonce, signature string) (*Agent, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	now := r.now()
	var agent *Agent
	err = r.store.InTransaction(ctx, func(tx Store) error {
		a, err := tx.GetAgent(ctx, name)
		if err != nil {
			return err
		}
		// The transition table is the state check: only a PROVISIONING
		// agent can move to VERIFYING, and only it has a challenge. The
		// move is on this transaction's copy; a refusal below discards it.
		if err := a.Transition(dnsidlog.AgentStateVerifying, now); err != nil {
			return err
		}
		if a.Challenge == nil {
			return fmt.Errorf("%w: %s", ErrNoChallenge, name)
		}
		// A plain comparison: the nonce is not a secret, since the same
		// caller reads it from the status route, and only the signature
		// proves anything, so its timing tells nobody anything new.
		if nonce != a.Challenge.Nonce {
			return fmt.Errorf("%w: %s", ErrNonceMismatch, name)
		}
		if a.Challenge.Expired(now) {
			return fmt.Errorf("%w: %s at %s", ErrChallengeExpired, name, a.Challenge.ExpiresAt.Format(time.RFC3339))
		}
		if err := verifySignature(a.OperationalKey, nonce, signature); err != nil {
			return err
		}
		if err := a.Transition(dnsidlog.AgentStateActive, now); err != nil {
			return err
		}
		a.Challenge = nil
		if err := tx.UpdateAgent(ctx, a); err != nil {
			return err
		}
		agent = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	return agent, nil
}

// verifySignature checks that signature is the base64url Ed25519
// signature over the bytes of nonce by key. Padding is tolerated; the
// contract says base64url and the SDK sends it unpadded. The R half of
// the signature gets the point check the public key got at registration
// (crypto.CheckEd25519Point), since crypto/ed25519 does not make it. An
// agent with no key, which Create never stores, is
// ErrInvalidOperationalKey: the registry's fault, not the caller's.
func verifySignature(key OperationalKey, nonce, signature string) error {
	if key.IsZero() {
		return fmt.Errorf("%w: the agent has no key to verify with", ErrInvalidOperationalKey)
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(signature, "="))
	if err != nil {
		return fmt.Errorf("%w: not base64url: %w", ErrInvalidSignature, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: %d bytes, want %d", ErrInvalidSignature, len(sig), ed25519.SignatureSize)
	}
	if err := crypto.CheckEd25519Point(sig[:crypto.PointSize]); err != nil {
		return fmt.Errorf("%w: R: %w", ErrInvalidSignature, err)
	}
	if !ed25519.Verify(key.Public(), []byte(nonce), sig) {
		return fmt.Errorf("%w: does not verify over the nonce with the operational key", ErrInvalidSignature)
	}
	return nil
}
