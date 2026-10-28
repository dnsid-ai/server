package registry

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ReasonCessationOfOperation is the specification's revocation reason
// for an agent its owner stopped, and the reason a cancel records.
const ReasonCessationOfOperation = "cessationOfOperation"

// ErrRevokedForAnotherReason reports a revoke of an agent already REVOKED
// with a different reason: its stream holds one REVOCATION, so the first
// reason is the one on record.
var ErrRevokedForAnotherReason = errors.New("registry: the agent is revoked for another reason")

// Revoke moves the agent to REVOKED with the specification's reason code,
// withdrawing its records, and, when its ISSUANCE is in the log, appends
// a REVOCATION entry after the move through the journal. A pending entry
// of the agent is cleared first: an ISSUANCE the log holds is finished,
// one it proves absent is dropped and the revoke appends nothing. It
// returns the agent as it is after the revoke, and pending true when the
// REVOCATION entry is still in the journal; the periodic pass appends it.
// Revoking a REVOKED agent again with the same reason changes nothing and
// answers the same way. It returns ErrInvalidRevocationReason,
// ErrInvalidDomain, ErrAgentNotFound, ErrRevokedForAnotherReason, a
// *TransitionError for a RETIRED agent, ErrEntryBusy while another call
// writes for the agent, ErrEntryIndeterminate when a pending ISSUANCE
// cannot be cleared, ErrLogUnavailable when the log did not answer before
// anything was journaled, or the store's or provider's error.
func (r *Registry) Revoke(ctx context.Context, fqdn, reason string) (agent *Agent, pending bool, err error) {
	return r.revoke(ctx, fqdn, reason, false)
}

// Cancel is Revoke with ReasonCessationOfOperation for an agent whose
// ISSUANCE is not in the log, and changes nothing for a cancelled agent.
// An agent with a chain head, including one whose pending ISSUANCE turns
// out to be in the log, is a *TransitionError.
func (r *Registry) Cancel(ctx context.Context, fqdn string) (agent *Agent, pending bool, err error) {
	return r.revoke(ctx, fqdn, ReasonCessationOfOperation, true)
}

func (r *Registry) revoke(ctx context.Context, fqdn, reason string, cancel bool) (*Agent, bool, error) {
	if !dnsidlog.ValidRevocationReason(reason) {
		return nil, false, ErrInvalidRevocationReason
	}
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	if !r.claim(name) {
		return nil, false, fmt.Errorf("%w: %s", ErrEntryBusy, name)
	}
	defer r.release(name)

	pending, err := r.clearPending(ctx, name, dnsidlog.LogEventRevocation)
	if err != nil {
		return nil, false, err
	}
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, false, err
	}
	if cancel && agent.Head != nil {
		return nil, false, &TransitionError{From: agent.State, To: dnsidlog.AgentStateRevoked}
	}
	if agent.State == dnsidlog.AgentStateRevoked {
		if agent.RevocationReason != reason {
			return nil, false, fmt.Errorf("%w: %s is revoked for %s", ErrRevokedForAnotherReason, name, agent.RevocationReason)
		}
		return agent, pending, nil
	}
	if !slices.Contains(transitions[agent.State], dnsidlog.AgentStateRevoked) {
		return nil, false, &TransitionError{From: agent.State, To: dnsidlog.AgentStateRevoked}
	}
	now := r.now().UTC().Truncate(time.Second)
	event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: name, Timestamp: now, Reason: reason}
	return r.appendAfter(ctx, agent, event, func(a *Agent) error { return a.Revoke(reason, now) })
}

// clearPending finishes the agent's pending entry, if it has one, before
// the caller appends an entry of type typ; the caller holds name in the
// running set. A pending ISSUANCE the log proves absent is dropped, and
// ErrEntryIndeterminate means the log could not say. Any other row is
// appended or left for the pass, and pending reports a row of typ still
// there.
func (r *Registry) clearPending(ctx context.Context, name string, typ dnsidlog.LogEventType) (pending bool, err error) {
	row, err := r.journal.Get(ctx, name)
	if errors.Is(err, ErrNoPendingEntry) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	ctx = context.WithoutCancel(ctx)
	if row.Type == typ {
		_, _, err := r.resumeBounded(ctx, name, appendIfAbsent)
		return err != nil && !errors.Is(err, errEntryDropped), nil
	}
	if row.Type != dnsidlog.LogEventIssuance {
		_, _, _ = r.resumeBounded(ctx, name, appendIfAbsent)
		return false, nil
	}
	_, _, err = r.resumeBounded(ctx, name, dropIfAbsent)
	if err != nil && !errors.Is(err, errEntryDropped) && !errors.Is(err, ErrNoPendingEntry) {
		return false, err
	}
	return false, nil
}

// appendAfter moves the agent with move, then appends event, signed by the
// entity key and chained to the agent's head, through the journal; an
// agent with no head, or a registry with no log, moves with no entry. The
// caller holds the agent in the running set and sets event's Timestamp to
// the time move records. A failed append leaves the move standing with
// pending true; a failed move, or ErrLogUnavailable before anything was
// journaled, is returned with nothing changed.
func (r *Registry) appendAfter(ctx context.Context, agent *Agent, event dnsidlog.LogEvent, move func(*Agent) error) (moved *Agent, pending bool, err error) {
	name := agent.FQDN
	if agent.Head == nil || r.tlog == nil {
		moved, err = r.transition(ctx, name, move)
		return moved, false, err
	}
	entry, err := r.signSuccessor(agent, event)
	if err != nil {
		return nil, false, err
	}
	from, err := r.tlog.Size(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("%w: reading the log's size: %w", ErrLogUnavailable, err)
	}
	if err := r.journalEntry(ctx, name, event.Type, entry, from); err != nil {
		return nil, false, err
	}
	if moved, err = r.transition(ctx, name, move); err != nil {
		// Never moved, so nothing is appended; a row the delete leaves is
		// an orphan the next pass drops.
		_ = r.journal.Delete(context.WithoutCancel(ctx), name)
		return nil, false, err
	}
	ctx = context.WithoutCancel(ctx)
	if _, _, err := r.resumeBounded(ctx, name, appendIfAbsent); err != nil {
		return moved, true, nil
	}
	if finished, err := r.store.GetAgent(ctx, name); err == nil {
		moved = finished
	}
	return moved, false, nil
}
