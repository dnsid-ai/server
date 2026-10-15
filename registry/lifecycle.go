package registry

import (
	"context"
	"errors"
	"fmt"
)

// Revoke ends the agent: it moves to REVOKED with the reason, any
// outstanding challenge is consumed, and an EventRevocation is recorded,
// in one transaction. Revocation is allowed from every state that is not
// terminal; a RETIRED or REVOKED agent matches ErrTransition with the
// states in the *TransitionError, and an invalid reason ErrRevocationReason.
// An unknown name matches ErrNotFound.
func (r *Registry) Revoke(ctx context.Context, fqdn string, reason RevocationReason, actor string) (*Agent, error) {
	return r.end(ctx, fqdn, func(a *Agent) error {
		if !reason.Valid() {
			return fmt.Errorf("registry: agent %s: %w: %q", a.FQDN, ErrRevocationReason, reason)
		}
		return nil
	}, reason, actor)
}

// Cancel ends a registration that has not completed: a PENDING or
// PROVISIONING agent is revoked with ReasonCessationOfOperation, since the
// specification has no cancelled state, and its challenge is consumed so
// it can no longer be answered. An agent in any other state matches
// ErrTransition with the states in the *TransitionError. An unknown name
// matches ErrNotFound.
func (r *Registry) Cancel(ctx context.Context, fqdn, actor string) (*Agent, error) {
	return r.end(ctx, fqdn, func(a *Agent) error {
		if a.State != StatePending && a.State != StateProvisioning {
			return &TransitionError{FQDN: a.FQDN, From: a.State, To: StateRevoked}
		}
		return nil
	}, ReasonCessationOfOperation, actor)
}

// end is Revoke and Cancel: load the agent, let allow refuse it, revoke it
// with the reason, drop its challenge and record the event, then tell the
// Observer once committed.
func (r *Registry) end(ctx context.Context, fqdn string, allow func(*Agent) error, reason RevocationReason, actor string) (*Agent, error) {
	fqdn, err := NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("registry: agent %q: %w", fqdn, ErrNotFound)
	}
	now := r.now()
	var agent *Agent
	var event *Event
	err = r.store().InTransaction(ctx, func(tx Tx) error {
		agent, err = tx.Agent(ctx, fqdn)
		if err != nil {
			return err
		}
		if err := allow(agent); err != nil {
			return err
		}
		if event, err = r.move(ctx, tx, agent, StateRevoked, EventRevocation, reason, actor, now); err != nil {
			return err
		}
		if err := tx.DeleteChallenge(ctx, fqdn); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	r.observe(ctx, agent, event)
	return agent, nil
}
