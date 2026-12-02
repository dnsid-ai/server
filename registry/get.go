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
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// Get returns the agent named fqdn. The name is normalised first, so a
// caller can spell it as it likes. It
// returns ErrInvalidDomain for a name that is not a DNS name and
// ErrAgentNotFound for one the store does not hold.
func (r *Registry) Get(ctx context.Context, fqdn string) (*Agent, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	return r.store.GetAgent(ctx, name)
}

// AgentStatus is an agent with where its stream stands in the log and its
// records in DNS.
type AgentStatus struct {
	Agent *Agent
	// Head is the last entry the registry finished, nil before the
	// agent's ISSUANCE is in the log.
	Head *LogPosition
	// Pending is the entries queued after the head, oldest first, empty
	// when there are none.
	Pending []PendingPosition
	// DNS is where the agent's records stand.
	DNS DNSState
}

// DNSState is where an agent's records stand in DNS.
type DNSState string

// The DNS states an agent reports.
const (
	// DNSNone is an agent that never had a DNS write: PROVISIONING with
	// no ISSUANCE journaled, or cancelled.
	DNSNone DNSState = "none"
	// DNSPending is an agent with a row in the journal, which keeps it
	// until DNS matches the store, or whose state its head does not imply.
	DNSPending DNSState = "pending"
	// DNSPublished is an agent whose records are written.
	DNSPublished DNSState = "published"
	// DNSWithdrawn is an ended agent whose records are removed.
	DNSWithdrawn DNSState = "withdrawn"
)

// LogPosition is a finished entry's place in its stream and in the log.
type LogPosition struct {
	Type dnsidlog.LogEventType
	// Sequence is the entry's seq, zero for the ISSUANCE.
	Sequence uint64
	Index    uint64
	// EventID is the entry's logical event ID, which a client compares
	// with its own entry's.
	EventID string
	// EntryHash is the hex SHA-256 of the entry's bytes, empty on a head
	// finished before heads kept it.
	EntryHash string
	// LogRef is the final event reference, <lr>@<index>.
	LogRef string
}

// PendingPosition is a journaled entry the registry has not finished.
type PendingPosition struct {
	Type     dnsidlog.LogEventType
	Sequence uint64
	EventID  string
	// EntryHash is the hex SHA-256 of the entry's bytes.
	EntryHash string
	// QueuedAt is when the entry was journaled.
	QueuedAt time.Time
	// Attempts counts the failed attempts to finish the entry, a failed
	// DNS write counted on the last row.
	Attempts int
}

// Status returns the agent named fqdn with where its stream stands, for
// the status route. The queue is read before the agent, since a row
// leaves only after the store holds its finish, so a closing entry
// journaled between the two reads is missed, with DNS pending unless it
// also reached the head; a later read shows it pending or at the head. It returns
// Get's errors and the journal's.
func (r *Registry) Status(ctx context.Context, fqdn string) (*AgentStatus, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, err
	}
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, err
	}
	return r.agentStatus(agent, queue), nil
}
