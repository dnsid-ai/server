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
)

// withProjectedAgent claims the agent at fqdn, waiting for a call that
// holds it, such as the background append of its ISSUANCE; reads it and
// its queue, and runs fn with the agent projected through its queue and
// the queue. It writes nothing for the queue: resume makes those moves.
// Nothing waits on the log before fn decides.
func (r *Registry) withProjectedAgent(ctx context.Context, fqdn string, fn func(agent *Agent, queue []*PendingEntry) (*Agent, bool, error)) (*Agent, bool, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	if err := r.claimWait(ctx, name); err != nil {
		return nil, false, err
	}
	defer r.release(name)

	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, false, err
	}
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, false, err
	}
	projected, err := project(agent, queue)
	if err != nil {
		return nil, false, err
	}
	return fn(projected, queue)
}
