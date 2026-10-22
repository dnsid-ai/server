package registry

import (
	"context"
	"errors"
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ErrNonceMismatch reports an answer whose nonce is not the agent's
// challenge: another value or an empty one. The caller reads the status
// route for the current challenge.
var ErrNonceMismatch = errors.New("registry: nonce is not the agent's challenge")

// ErrChallengeExpired reports an answer that arrived after the challenge
// stopped being answerable. Nothing re-issues a challenge yet.
var ErrChallengeExpired = errors.New("registry: challenge expired")

// ErrNoChallenge reports a PROVISIONING agent with no challenge, which
// Create never produces: the registry's own fault, not the caller's.
var ErrNoChallenge = errors.New("registry: agent is PROVISIONING with no challenge")

// AnswerChallenge is the proof of key possession (ADR 0001): the agent
// named fqdn answers its challenge with the nonce and the Ed25519
// signature over the nonce's bytes by its operational key, parsed from
// the wire by ParseSignature. A right answer moves the agent
// PROVISIONING to VERIFYING to ACTIVE in one transaction, so a failure
// anywhere leaves the agent as it was, and returns the agent as stored.
// The challenge stays on the agent as the answer that was accepted.
//
// The call is idempotent: the accepted answer sent again to the ACTIVE
// agent is accepted again, with nothing written, so a client that lost
// the first 202 can retry. Any other answer to an agent that is not
// PROVISIONING is the *TransitionError, since only a PROVISIONING agent
// has a challenge to answer; that includes a right answer to an agent
// that has since been revoked.
//
// The refusals, in the order they are checked: ErrInvalidDomain for a
// name that is not a DNS name, ErrAgentNotFound for one the store does
// not hold, the *TransitionError, ErrNonceMismatch, ErrChallengeExpired
// and ErrInvalidSignature for a signature the operational key did not
// make, the zero Signature included. A nonce activates the agent at most
// once with no consume step of its own: only a PROVISIONING agent is
// moved, a right answer leaves PROVISIONING, every challenge is a fresh
// nonce, and the Store serialises transactions on one agent, so of two
// right answers at the same moment the second finds the agent ACTIVE
// and is the replay.
func (r *Registry) AnswerChallenge(ctx context.Context, fqdn, nonce string, signature Signature) (*Agent, error) {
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
			if replays(a, nonce, signature) {
				agent = a
				return nil
			}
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
		// An agent with no key, which Create never stores, is the
		// registry's fault, not the caller's.
		if a.OperationalKey.IsZero() {
			return fmt.Errorf("%w: the agent has no key to verify with", ErrInvalidOperationalKey)
		}
		if !signature.Verify(a.OperationalKey, []byte(nonce)) {
			return fmt.Errorf("%w: does not verify over the nonce with the operational key", ErrInvalidSignature)
		}
		if err := a.Transition(dnsidlog.AgentStateActive, now); err != nil {
			return err
		}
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

// replays reports whether nonce and signature are the answer that
// activated a: the nonce of the challenge the agent keeps, signed by its
// operational key. Expiry is not looked at; the answer was in time when
// it was accepted.
func replays(a *Agent, nonce string, signature Signature) bool {
	return a.State == dnsidlog.AgentStateActive && a.Challenge != nil &&
		nonce == a.Challenge.Nonce && signature.Verify(a.OperationalKey, []byte(nonce))
}
