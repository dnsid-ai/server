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
	"errors"
	"fmt"
	"slices"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ErrRevokedForAnotherReason reports a revoke of an agent already REVOKED
// with a different reason: its stream holds one REVOCATION, so the first
// reason is the one on record.
var ErrRevokedForAnotherReason = errors.New("registry: the agent is revoked for another reason")

// ErrIssuanceInProgress reports a cancel of an agent whose ISSUANCE is
// journaled: it counts as submitted, so the agent can only be revoked. It
// comes with a *TransitionError.
var ErrIssuanceInProgress = errors.New("registry: the agent's ISSUANCE is submitted")

// ErrNothingSubmitted reports a revoke of an agent with no ISSUANCE
// submitted: it has no stream to end, so the caller cancels it instead.
var ErrNothingSubmitted = errors.New("registry: nothing of the agent is submitted")

// Revoke moves the agent to REVOKED with the specification's reason code
// and queues a REVOCATION behind its head or its pending entries, an
// ISSUANCE included, so a revoke never waits on the log. A non-empty
// streamID names the registration meant, and another stream is
// ErrStreamMoved. It answers the agent with its queue read under the claim
// after the move. A move the store refuses answers its error, and its row
// stays for a retry or the resume pending process; a withdrawal the DNS
// provider refuses is no error, and the row stays until a later run takes
// it. It returns ErrInvalidRevocationReason, ErrInvalidDomain,
// ErrAgentNotFound, ErrStreamMoved, ErrRevokedForAnotherReason,
// ErrNothingSubmitted for an agent with neither a head nor a pending
// entry, a *TransitionError, ErrEntryBusy when ctx ends while it waits for
// another call on the agent, or the store's error.
func (r *Registry) Revoke(ctx context.Context, fqdn, streamID, reason string) (*AgentStatus, error) {
	if !dnsidlog.ValidRevocationReason(reason) {
		return nil, ErrInvalidRevocationReason
	}
	return r.withProjectedAgent(ctx, fqdn, streamID, func(agent *Agent, queue []*PendingEntry) (*Agent, error) {
		if agent.State == dnsidlog.AgentStateRevoked {
			if agent.RevocationReason != reason {
				return nil, fmt.Errorf("%w: %s is revoked for %s", ErrRevokedForAnotherReason, agent.FQDN, agent.RevocationReason)
			}
			return r.settle(ctx, agent.FQDN)
		}
		if !slices.Contains(transitions[agent.State], dnsidlog.AgentStateRevoked) {
			return nil, &TransitionError{From: agent.State, To: dnsidlog.AgentStateRevoked}
		}
		event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: agent.FQDN, Timestamp: r.stamp(), Reason: reason}
		return r.appendEntry(ctx, agent, queue, event)
	})
}

// Cancel deletes an agent with no head and no pending entry, writing
// nothing to the log or DNS, emits CANCELLED, and answers the agent as it
// was. A non-empty streamID names the registration meant, as on Revoke.
// An agent whose ISSUANCE is journaled is a *TransitionError with
// ErrIssuanceInProgress, and one with a head or another entry queued a
// *TransitionError. It also returns ErrInvalidDomain, ErrAgentNotFound,
// ErrStreamMoved, ErrEntryBusy, or the journal's or the store's error.
func (r *Registry) Cancel(ctx context.Context, fqdn, streamID string) (*AgentStatus, error) {
	return r.withProjectedAgent(ctx, fqdn, streamID, func(agent *Agent, queue []*PendingEntry) (*Agent, error) {
		refused := &TransitionError{From: agent.State, To: dnsidlog.AgentStateRevoked}
		if agent.Head == nil && slices.ContainsFunc(queue, func(e *PendingEntry) bool { return e.Type == dnsidlog.LogEventIssuance }) {
			return nil, fmt.Errorf("%w: %w", ErrIssuanceInProgress, refused)
		}
		if agent.Head != nil || len(queue) > 0 {
			return nil, refused
		}
		if err := r.store.DeleteAgent(ctx, agent.FQDN, agent.StreamID); err != nil {
			return nil, err
		}
		r.emit(ctx, Event{FQDN: agent.FQDN, From: agent.State, At: r.stamp()})
		return agent, nil
	})
}
