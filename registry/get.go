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

// AgentStatus is an agent with where its stream stands in the log: the
// entry its chain head names, and the last entry the journal holds after
// it.
type AgentStatus struct {
	Agent *Agent
	// Head is the last entry the registry finished, nil before the
	// agent's ISSUANCE is in the log.
	Head *LogPosition
	// Pending is the type of the last entry queued after the head, empty
	// when there is none.
	Pending dnsidlog.LogEventType
}

// LogPosition is a finished entry's place in the log.
type LogPosition struct {
	Type  dnsidlog.LogEventType
	Index uint64
	// EventID is the entry's logical event ID, which a client compares
	// with its own entry's.
	EventID string
	// LogRef is the final event reference, <lr>@<index>.
	LogRef string
}

// Status returns the agent named fqdn with where its stream stands, for
// the status route. The queue is read before the agent, since a row
// leaves only after the store holds its finish. It returns Get's errors
// and the journal's.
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
