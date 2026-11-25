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
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAgentStatusPending: the last row past the head is pending, a row the
// head covers is not, and a closed agent whose head leaves it ACTIVE has
// its closing entry pending even when the read missed the row.
func TestAgentStatusPending(t *testing.T) {
	issued := ChainHead{Type: dnsidlog.LogEventIssuance, Sequence: 0, Index: 7}
	revoked := ChainHead{Type: dnsidlog.LogEventRevocation, Sequence: 1, Index: 8}
	issuance := &PendingEntry{Sequence: 0, Type: dnsidlog.LogEventIssuance}
	revocation := &PendingEntry{Sequence: 1, Type: dnsidlog.LogEventRevocation}
	for name, tc := range map[string]struct {
		state dnsidlog.AgentState
		head  *ChainHead
		queue []*PendingEntry
		want  dnsidlog.LogEventType
	}{
		"nothing submitted":                 {dnsidlog.AgentStateProvisioning, nil, nil, ""},
		"ISSUANCE queued":                   {dnsidlog.AgentStateProvisioning, nil, []*PendingEntry{issuance}, dnsidlog.LogEventIssuance},
		"ISSUANCE and REVOCATION queued":    {dnsidlog.AgentStateRevoked, nil, []*PendingEntry{issuance, revocation}, dnsidlog.LogEventRevocation},
		"finished ISSUANCE kept":            {dnsidlog.AgentStateActive, &issued, []*PendingEntry{issuance}, ""},
		"finished REVOCATION kept":          {dnsidlog.AgentStateRevoked, &revoked, []*PendingEntry{issuance, revocation}, ""},
		"finished row, REVOCATION queued":   {dnsidlog.AgentStateRevoked, &issued, []*PendingEntry{issuance, revocation}, dnsidlog.LogEventRevocation},
		"REVOKED, row read after finish":    {dnsidlog.AgentStateRevoked, &issued, nil, dnsidlog.LogEventRevocation},
		"RETIRED, row read after finish":    {dnsidlog.AgentStateRetired, &issued, nil, dnsidlog.LogEventRetirement},
		"RETIREMENT whose store move fails": {dnsidlog.AgentStateActive, &issued, []*PendingEntry{{Sequence: 1, Type: dnsidlog.LogEventRetirement}}, dnsidlog.LogEventRetirement},
	} {
		t.Run(name, func(t *testing.T) {
			r, _, store := transitionRegistry(t)
			agent := store.agents["alice.agents.example.test"]
			agent.State, agent.Head = tc.state, tc.head
			status := r.agentStatus(agent, tc.queue)
			assert.Equal(t, tc.want, status.Pending)
			if tc.head == nil {
				assert.Nil(t, status.Head)
				return
			}
			require.NotNil(t, status.Head)
			ref := string(r.streamReference(agent).FinalEventRef(tc.head.Index))
			assert.Equal(t, LogPosition{Type: tc.head.Type, Index: tc.head.Index, LogRef: ref}, *status.Head)
		})
	}
}
