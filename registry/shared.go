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
	"encoding/json"
	"fmt"
	"slices"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// agentStatus is the status of agent with queue, its rows in sequence
// order, leaving out a row of another registration of the name that a read
// without the claim can see. A row the head covers, kept while DNS catches
// up, is not pending but keeps DNS pending; a row at the head's sequence
// with other bytes is contradicted and stays listed.
func (r *Registry) agentStatus(agent *Agent, queue []*PendingEntry) *AgentStatus {
	queue = ownRows(agent, queue)
	status := &AgentStatus{Agent: agent, Pending: []PendingPosition{}, DNS: dnsState(agent, len(queue) > 0)}
	h := agent.Head
	if h != nil {
		status.Head = &LogPosition{
			Type:      h.Type,
			Sequence:  h.Sequence,
			Index:     h.Index,
			EventID:   h.EventID,
			EntryHash: h.EntryHash,
			LogRef:    string(r.streamReference(agent).FinalEventRef(h.Index)),
		}
	}
	for _, e := range queue {
		// The registry built the row's bytes, so they parse; a row that
		// does not is listed without its event ID.
		id, _, _, _ := entryChain(e.Entry)
		if h != nil && (e.Sequence < h.Sequence || e.Sequence == h.Sequence && id == h.EventID) {
			continue
		}
		status.Pending = append(status.Pending, PendingPosition{
			Type:      e.Type,
			Sequence:  e.Sequence,
			EventID:   id,
			EntryHash: dnsidcrypto.EntryHash(e.Entry),
			QueuedAt:  e.MarkedAt,
			Attempts:  e.Attempts,
		})
	}
	return status
}

// dnsState is where the agent's records stand: pending while it has a row,
// since resume syncs DNS before it completes one, or while its state is not
// the one its head implies, which only an unfinished entry leaves; otherwise
// from its state.
func dnsState(agent *Agent, rows bool) DNSState {
	switch {
	case rows:
		return DNSPending
	case agent.Cancelled, agent.Head == nil && agent.State == dnsidlog.AgentStateProvisioning:
		return DNSNone
	case agent.Head == nil || impliedStates[agent.Head.Type] != agent.State:
		return DNSPending
	case Published(agent.State):
		return DNSPublished
	default:
		return DNSWithdrawn
	}
}

// ownRows is queue without the rows of another registration of the name,
// which a read without the claim can see.
func ownRows(agent *Agent, queue []*PendingEntry) []*PendingEntry {
	return slices.DeleteFunc(slices.Clone(queue), func(e *PendingEntry) bool {
		stream, ok := entryStream(e.Entry)
		return ok && stream != agent.StreamID
	})
}

// entryStream is the stream an entry's lr names, with ok false when the
// entry carries no lr that parses.
func entryStream(entry []byte) (string, bool) {
	var named struct {
		LR string `json:"lr"`
	}
	if err := json.Unmarshal(entry, &named); err != nil {
		return "", false
	}
	ref, err := c2sptlog.ParseReference(named.LR)
	if err != nil {
		return "", false
	}
	return ref.StreamID, true
}

// appendEntry signs event, timestamped by the caller, chained to the tail
// of the agent's queue or to its head, journals it at the next sequence,
// and settles the queue through resume, which makes the move the entry
// implies from the row. A failed move answers its error and keeps the row
// for a retry or the resume pending process.
func (r *Registry) appendEntry(ctx context.Context, agent *Agent, queue []*PendingEntry, event dnsidlog.LogEvent) (*Agent, error) {
	name := agent.FQDN
	tail, bound, err := r.queueTail(agent, queue)
	if err != nil {
		return nil, err
	}
	entry, err := r.signSuccessor(agent, tail, event)
	if err != nil {
		return nil, err
	}
	// The entry cannot be below a size the log has shown either, so the
	// lookup starts at the higher of the two without a call.
	from := max(bound, r.logSize.Load())
	if err := r.journalEntry(ctx, name, tail.Sequence+1, event.Type, entry, from); err != nil {
		return nil, err
	}
	return r.settle(ctx, name)
}

// settle is resume for a caller that reads the queue itself afterwards.
func (r *Registry) settle(ctx context.Context, fqdn string) (*Agent, error) {
	agent, _, err := r.resume(ctx, fqdn)
	return agent, err
}

// queueTail is what the agent's next entry chains from: the head after the
// last row of its queue, or its head when the queue is empty. bound is
// where that entry's lookup can start, since it cannot be in the log
// before its predecessor.
func (r *Registry) queueTail(agent *Agent, queue []*PendingEntry) (tail ChainHead, bound uint64, err error) {
	if len(queue) > 0 {
		last := queue[len(queue)-1]
		tail, _, err = r.headAfter(agent, last)
		if err != nil {
			return ChainHead{}, 0, err
		}
		return tail, last.FromSize, nil
	}
	if agent.Head == nil {
		return ChainHead{}, 0, fmt.Errorf("registry: %s has no ISSUANCE to chain from", agent.FQDN)
	}
	return *agent.Head, agent.Head.Index, nil
}

// resumeAcknowledged settles the agent's queue through resume, waiting
// for a call that holds the agent. It returns whether rows are left,
// ErrEntryBusy when ctx ends while it waits, and resume's error.
func (r *Registry) resumeAcknowledged(ctx context.Context, fqdn string) (bool, error) {
	if err := r.claimWait(ctx, fqdn); err != nil {
		return false, err
	}
	defer r.release(fqdn)
	_, pending, err := r.resume(ctx, fqdn)
	return pending, err
}
