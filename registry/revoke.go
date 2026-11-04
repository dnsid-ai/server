package registry

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ReasonCessationOfOperation is the specification's revocation reason
// for an agent its owner stopped, and the reason a cancel records.
const ReasonCessationOfOperation = "cessationOfOperation"

// ErrRevokedForAnotherReason reports a revoke of an agent already REVOKED
// with a different reason: its stream holds one REVOCATION, so the first
// reason is the one on record.
var ErrRevokedForAnotherReason = errors.New("registry: the agent is revoked for another reason")

// ErrNoChainHead reports an agent whose ISSUANCE was accepted with no
// chain head stored and whose entry the log does not hold, so the head
// cannot be rebuilt: the store and the log disagree.
var ErrNoChainHead = errors.New("registry: the agent's ISSUANCE is accepted but its chain head cannot be rebuilt from the log")

// ErrIssuanceInProgress reports a cancel of an agent whose ISSUANCE is
// journaled: it counts as submitted, so the agent can only be revoked. It
// comes with a *TransitionError.
var ErrIssuanceInProgress = errors.New("registry: the agent's ISSUANCE is submitted")

// Revoke moves the agent to REVOKED with the specification's reason code
// and queues a REVOCATION behind its head or its pending entries, an
// ISSUANCE included, so a revoke never waits on the log. An agent with
// neither is cancelled: it moves with no entry. pending is true while
// the agent has entries in the journal. A move the store refuses answers
// its error, and its row stays for a retry or the resume pending process;
// a withdrawal the DNS provider refuses is no error, and pending is true
// until a later run takes it. It returns ErrInvalidRevocationReason,
// ErrInvalidDomain, ErrAgentNotFound, ErrRevokedForAnotherReason,
// ErrNoChainHead, a *TransitionError, ErrEntryBusy when ctx ends while it
// waits for another call on the agent, ErrLogUnavailable when a missing
// chain head cannot be read from the log, or the store's error.
func (r *Registry) Revoke(ctx context.Context, fqdn, reason string) (agent *Agent, pending bool, err error) {
	return r.revoke(ctx, fqdn, reason, false)
}

// Cancel is Revoke with ReasonCessationOfOperation for an agent with no
// head and no pending entry, and changes nothing for a cancelled agent.
// An agent whose ISSUANCE is journaled is a *TransitionError with
// ErrIssuanceInProgress, and one with a head or another entry queued a
// *TransitionError.
func (r *Registry) Cancel(ctx context.Context, fqdn string) (agent *Agent, pending bool, err error) {
	return r.revoke(ctx, fqdn, ReasonCessationOfOperation, true)
}

func (r *Registry) revoke(ctx context.Context, fqdn, reason string, cancel bool) (*Agent, bool, error) {
	if !dnsidlog.ValidRevocationReason(reason) {
		return nil, false, ErrInvalidRevocationReason
	}
	return r.withProjectedAgent(ctx, fqdn, func(agent *Agent, queue []*PendingEntry) (*Agent, bool, error) {
		refused := &TransitionError{From: agent.State, To: dnsidlog.AgentStateRevoked}
		if cancel && slices.ContainsFunc(queue, func(e *PendingEntry) bool { return e.Type == dnsidlog.LogEventIssuance }) {
			return nil, false, fmt.Errorf("%w: %w", ErrIssuanceInProgress, refused)
		}
		if cancel && (agent.Head != nil || len(queue) > 0) {
			return nil, false, refused
		}
		if agent.State == dnsidlog.AgentStateRevoked {
			if agent.RevocationReason != reason {
				return nil, false, fmt.Errorf("%w: %s is revoked for %s", ErrRevokedForAnotherReason, agent.FQDN, agent.RevocationReason)
			}
			return r.resume(ctx, agent.FQDN)
		}
		if !slices.Contains(transitions[agent.State], dnsidlog.AgentStateRevoked) {
			return nil, false, refused
		}
		now := r.now().UTC().Truncate(time.Second)
		if agent.Head == nil && len(queue) == 0 {
			moved, err := r.transition(ctx, agent.FQDN, func(a *Agent) error {
				if err := a.Revoke(reason, now); err != nil {
					return err
				}
				if a.Issuance != nil {
					a.Issuance.State = IssuanceCancelled
				}
				return nil
			})
			return moved, false, err
		}
		event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: agent.FQDN, Timestamp: now, Reason: reason}
		return r.appendEntry(ctx, agent, queue, event)
	})
}

// appendEntry signs event, timestamped by the caller, chained to the tail
// of the agent's queue or to its head, journals it at the next sequence,
// and settles the queue through resume, which makes the move the entry
// implies from the row. A failed move answers its error and keeps the row
// for a retry or the resume pending process.
func (r *Registry) appendEntry(ctx context.Context, agent *Agent, queue []*PendingEntry, event dnsidlog.LogEvent) (*Agent, bool, error) {
	name := agent.FQDN
	if agent.Head == nil && len(queue) == 0 {
		return nil, false, fmt.Errorf("%w: %s", ErrNoChainHead, name)
	}
	// The entry cannot be in the log before its predecessor or below a size
	// the log has shown, so the lookup starts at the higher without a call.
	var tail ChainHead
	var bound uint64
	if len(queue) > 0 {
		last := queue[len(queue)-1]
		link, _, err := r.link(agent, last)
		if err != nil {
			return nil, false, err
		}
		tail, bound = link, last.FromSize
	} else {
		tail, bound = *agent.Head, agent.Head.Index
	}
	entry, err := r.signSuccessor(agent, tail, event)
	if err != nil {
		return nil, false, err
	}
	from := max(bound, r.logSize.Load())
	if err := r.journalEntry(ctx, name, tail.Sequence+1, event.Type, entry, from); err != nil {
		return nil, false, err
	}
	return r.resume(ctx, name)
}
