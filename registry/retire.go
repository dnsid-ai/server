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

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Retire moves an ACTIVE agent to RETIRED and queues a RETIREMENT behind
// its head or its pending entries; retiring a RETIRED agent changes
// nothing. A non-empty streamID names the registration meant, and another
// stream is ErrStreamMoved. It answers the agent with its queue read under
// the claim after the move. A move the store refuses answers its error,
// and its row stays for a retry or the resume pending process; a
// withdrawal the DNS provider refuses is no error, and the row stays until
// a later run takes it. It returns ErrInvalidDomain, ErrAgentNotFound,
// ErrStreamMoved, a *TransitionError, ErrEntryBusy when ctx ends while it
// waits for another call on the agent, or the store's error.
func (r *Registry) Retire(ctx context.Context, fqdn, streamID string) (*AgentStatus, error) {
	return r.withProjectedAgent(ctx, fqdn, streamID, func(agent *Agent, queue []*PendingEntry) (*Agent, error) {
		if agent.State == dnsidlog.AgentStateRetired {
			return r.settle(ctx, agent.FQDN)
		}
		if agent.State != dnsidlog.AgentStateActive {
			return nil, &TransitionError{From: agent.State, To: dnsidlog.AgentStateRetired}
		}
		now := r.stamp()
		event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRetirement, Domain: agent.FQDN, Timestamp: now}
		return r.appendEntry(ctx, agent, queue, event)
	})
}
