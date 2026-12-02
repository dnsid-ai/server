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

// ReasonCessationOfOperation is the specification's revocation reason
// for an agent its owner stopped, and the reason a cancel records.
const ReasonCessationOfOperation = "cessationOfOperation"

// ErrRevokedForAnotherReason reports a revoke of an agent already REVOKED
// with a different reason: its stream holds one REVOCATION, so the first
// reason is the one on record. A cancelled agent has no REVOCATION, so a
// revoke of it with any reason answers it unchanged.
var ErrRevokedForAnotherReason = errors.New("registry: the agent is revoked for another reason")

// ErrIssuanceInProgress reports a cancel of an agent whose ISSUANCE is
// journaled: it counts as submitted, so the agent can only be revoked. It
// comes with a *TransitionError.
var ErrIssuanceInProgress = errors.New("registry: the agent's ISSUANCE is submitted")

// Revoke moves the agent to REVOKED with the specification's reason code
// and queues a REVOCATION behind its head or its pending entries, an
// ISSUANCE included, so a revoke never waits on the log. An agent with
// neither is cancelled: it moves with no entry. A non-empty streamID names
// the registration meant, and another stream is ErrStreamMoved. It answers
// the agent with its queue read under the claim after the move. A move the
// store refuses answers its error, and its row stays for a retry or the
// resume pending process; a withdrawal the DNS provider refuses is no
// error, and the row stays until a later run takes it. It returns
// ErrInvalidRevocationReason, ErrInvalidDomain, ErrAgentNotFound,
// ErrStreamMoved, ErrRevokedForAnotherReason, a *TransitionError,
// ErrEntryBusy when ctx ends while it waits for another call on the agent,
// or the store's error.
func (r *Registry) Revoke(ctx context.Context, fqdn, streamID, reason string) (*AgentStatus, error) {
	return r.revoke(ctx, fqdn, streamID, reason, false)
}

// Cancel is Revoke with ReasonCessationOfOperation for an agent with no
// head and no pending entry, and changes nothing for a cancelled agent,
// whatever reason cancelled it.
// An agent whose ISSUANCE is journaled is a *TransitionError with
// ErrIssuanceInProgress, and one with a head or another entry queued a
// *TransitionError.
func (r *Registry) Cancel(ctx context.Context, fqdn, streamID string) (*AgentStatus, error) {
	return r.revoke(ctx, fqdn, streamID, ReasonCessationOfOperation, true)
}

func (r *Registry) revoke(ctx context.Context, fqdn, streamID, reason string, cancel bool) (*AgentStatus, error) {
	if !dnsidlog.ValidRevocationReason(reason) {
		return nil, ErrInvalidRevocationReason
	}
	return r.withProjectedAgent(ctx, fqdn, streamID, func(agent *Agent, queue []*PendingEntry) (*Agent, error) {
		refused := &TransitionError{From: agent.State, To: dnsidlog.AgentStateRevoked}
		if cancel && agent.Head == nil && slices.ContainsFunc(queue, func(e *PendingEntry) bool { return e.Type == dnsidlog.LogEventIssuance }) {
			return nil, fmt.Errorf("%w: %w", ErrIssuanceInProgress, refused)
		}
		if cancel && (agent.Head != nil || len(queue) > 0) {
			return nil, refused
		}
		if agent.State == dnsidlog.AgentStateRevoked {
			if !agent.Cancelled && agent.RevocationReason != reason {
				return nil, fmt.Errorf("%w: %s is revoked for %s", ErrRevokedForAnotherReason, agent.FQDN, agent.RevocationReason)
			}
			return r.settle(ctx, agent.FQDN)
		}
		if !slices.Contains(transitions[agent.State], dnsidlog.AgentStateRevoked) {
			return nil, refused
		}
		now := r.stamp()
		if agent.Head == nil && len(queue) == 0 {
			return r.transition(ctx, agent.FQDN, func(a *Agent) error {
				if err := a.Revoke(reason, now); err != nil {
					return err
				}
				a.Cancelled = true
				return nil
			})
		}
		event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: agent.FQDN, Timestamp: now, Reason: reason}
		return r.appendEntry(ctx, agent, queue, event)
	})
}
