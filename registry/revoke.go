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
// ErrInvalidDomain, ErrAgentNotFound, ErrRevokedForAnotherReason, a
// *TransitionError, ErrEntryBusy when ctx ends while it waits for another
// call on the agent, or the store's error.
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
				a.Cancelled = true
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
	tail, bound, err := r.queueTail(agent, queue)
	if err != nil {
		return nil, false, err
	}
	entry, err := r.signSuccessor(agent, tail, event)
	if err != nil {
		return nil, false, err
	}
	// The entry cannot be below a size the log has shown either, so the
	// lookup starts at the higher of the two without a call.
	from := max(bound, r.logSize.Load())
	if err := r.journalEntry(ctx, name, tail.Sequence+1, event.Type, entry, from); err != nil {
		return nil, false, err
	}
	return r.resume(ctx, name)
}

// queueTail is what the agent's next entry chains from: the link of the
// last row of its queue, or its head when the queue is empty. bound is
// where that entry's lookup can start, since it cannot be in the log
// before its predecessor.
func (r *Registry) queueTail(agent *Agent, queue []*PendingEntry) (tail ChainHead, bound uint64, err error) {
	if len(queue) > 0 {
		last := queue[len(queue)-1]
		link, _, err := r.link(agent, last)
		if err != nil {
			return ChainHead{}, 0, err
		}
		return link, last.FromSize, nil
	}
	if agent.Head == nil {
		return ChainHead{}, 0, fmt.Errorf("registry: %s has no ISSUANCE to chain from", agent.FQDN)
	}
	return *agent.Head, agent.Head.Index, nil
}
