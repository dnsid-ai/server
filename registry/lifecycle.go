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

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// ErrStreamMoved reports a revoke, cancel or retire that names a stream
// other than the current agent's, or a submitted entry whose lr does: the
// name was registered again since. Nothing is changed.
var ErrStreamMoved = errors.New("registry: the stream is not the name's current one")

// checkStream is ErrStreamMoved for an entry whose lr names a stream other
// than agent's, and nil for one whose lr does not parse, which the entry's
// own checks refuse.
func checkStream(agent *Agent, entry []byte) error {
	if stream, ok := entryStream(entry); ok && stream != agent.StreamID {
		return fmt.Errorf("%w: %s is stream %s now, and the entry is of stream %s", ErrStreamMoved, agent.FQDN, agent.StreamID, stream)
	}
	return nil
}

// withProjectedAgent claims the agent at fqdn, waiting for a call that
// holds it, such as the background append of its ISSUANCE; reads it and
// its queue, and runs fn with the agent projected through its queue and
// the queue. A non-empty streamID other than the agent's is ErrStreamMoved
// before fn runs. It writes nothing for the queue: resume makes those
// moves. Nothing waits on the log before fn decides. It answers the agent
// fn returns with its queue as read afterwards, under the claim; when that
// read fails, it answers the agent without its queue, since fn may have
// changed it.
func (r *Registry) withProjectedAgent(ctx context.Context, fqdn, streamID string, fn func(agent *Agent, queue []*PendingEntry) (*Agent, error)) (*AgentStatus, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	if err := r.claimWait(ctx, name); err != nil {
		return nil, err
	}
	defer r.release(name)

	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, err
	}
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, err
	}
	if streamID != "" && streamID != agent.StreamID {
		return nil, fmt.Errorf("%w: %s is stream %s now, not stream %s", ErrStreamMoved, name, agent.StreamID, streamID)
	}
	projected, err := project(agent, queue)
	if err != nil {
		return nil, err
	}
	after, err := fn(projected, queue)
	if err != nil {
		return nil, err
	}
	if queue, err = r.journal.Pending(ctx, name); err != nil {
		r.metrics.journalFailures.WithLabelValues(journalRead).Inc()
		r.logger.Error("journal read failed", "fqdn", name, "error", err)
		// Without the queue, DNS is not known to be finished.
		status := r.agentStatus(after, nil)
		if status.DNS != DNSNone {
			status.DNS = DNSPending
		}
		return status, nil
	}
	return r.agentStatus(after, queue), nil
}
