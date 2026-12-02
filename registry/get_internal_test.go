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
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// TestAgentStatusPending: the rows past the head or contradicting it are
// pending, oldest first, and a row the head covers is not; any row, or a
// state the head does not imply, keeps DNS pending.
func TestAgentStatusPending(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, _, store := transitionRegistry(t)
	a := store.agents[fqdn]
	entry, err := r.prepareIssuance(t.Context(), a, r.now())
	require.NoError(t, err)
	issuance := &PendingEntry{FQDN: fqdn, Sequence: 0, Type: dnsidlog.LogEventIssuance, Entry: entry}
	issued, _, err := r.headAfter(a, issuance)
	require.NoError(t, err)
	issued.Index, issued.EntryHash = 7, "aa"
	revoke := func(at time.Time) *PendingEntry {
		event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: fqdn, Timestamp: at.Truncate(time.Second), Reason: "keyCompromise"}
		entry, err := r.signSuccessor(a, issued, event)
		require.NoError(t, err)
		return &PendingEntry{FQDN: fqdn, Sequence: 1, Type: dnsidlog.LogEventRevocation, Entry: entry}
	}
	revocation, other := revoke(t0), revoke(t0.Add(time.Hour))
	revoked, _, err := r.headAfter(a, revocation)
	require.NoError(t, err)
	revoked.Index = 8
	iss, rev := dnsidlog.LogEventIssuance, dnsidlog.LogEventRevocation
	for name, tc := range map[string]struct {
		state     dnsidlog.AgentState
		cancelled bool
		head      *ChainHead
		queue     []*PendingEntry
		want      []dnsidlog.LogEventType
		dns       DNSState
	}{
		"nothing submitted":                 {dnsidlog.AgentStateProvisioning, false, nil, nil, nil, DNSNone},
		"PENDING":                           {dnsidlog.AgentStatePending, false, nil, nil, nil, DNSNone},
		"cancelled":                         {dnsidlog.AgentStateRevoked, true, nil, nil, nil, DNSNone},
		"ISSUANCE queued":                   {dnsidlog.AgentStateProvisioning, false, nil, []*PendingEntry{issuance}, []dnsidlog.LogEventType{iss}, DNSPending},
		"ISSUANCE and REVOCATION queued":    {dnsidlog.AgentStateRevoked, false, nil, []*PendingEntry{issuance, revocation}, []dnsidlog.LogEventType{iss, rev}, DNSPending},
		"finished ISSUANCE kept":            {dnsidlog.AgentStateActive, false, &issued, []*PendingEntry{issuance}, nil, DNSPending},
		"finished REVOCATION kept":          {dnsidlog.AgentStateRevoked, false, &revoked, []*PendingEntry{issuance, revocation}, nil, DNSPending},
		"finished row, REVOCATION queued":   {dnsidlog.AgentStateRevoked, false, &issued, []*PendingEntry{issuance, revocation}, []dnsidlog.LogEventType{rev}, DNSPending},
		"another REVOCATION at the head":    {dnsidlog.AgentStateRevoked, false, &revoked, []*PendingEntry{other}, []dnsidlog.LogEventType{rev}, DNSPending},
		"RETIREMENT whose store move fails": {dnsidlog.AgentStateActive, false, &issued, []*PendingEntry{{Sequence: 1, Type: dnsidlog.LogEventRetirement}}, []dnsidlog.LogEventType{dnsidlog.LogEventRetirement}, DNSPending},
		"ACTIVE":                            {dnsidlog.AgentStateActive, false, &issued, nil, nil, DNSPublished},
		"REVOKED, row read after finish":    {dnsidlog.AgentStateRevoked, false, &issued, nil, nil, DNSPending},
		"RETIRED, row read after finish":    {dnsidlog.AgentStateRetired, false, &issued, nil, nil, DNSPending},
		"REVOKED with no head, row unread":  {dnsidlog.AgentStateRevoked, false, nil, nil, nil, DNSPending},
		"REVOKED":                           {dnsidlog.AgentStateRevoked, false, &revoked, nil, nil, DNSWithdrawn},
	} {
		t.Run(name, func(t *testing.T) {
			agent := *a
			agent.State, agent.Cancelled, agent.Head = tc.state, tc.cancelled, tc.head
			status := r.agentStatus(&agent, tc.queue)
			types := []dnsidlog.LogEventType{}
			for _, p := range status.Pending {
				types = append(types, p.Type)
			}
			assert.Equal(t, append([]dnsidlog.LogEventType{}, tc.want...), types)
			assert.Equal(t, tc.dns, status.DNS)
			if tc.head == nil {
				assert.Nil(t, status.Head)
				return
			}
			require.NotNil(t, status.Head)
			ref := string(r.streamReference(&agent).FinalEventRef(tc.head.Index))
			want := LogPosition{Type: tc.head.Type, Sequence: tc.head.Sequence, Index: tc.head.Index, EventID: tc.head.EventID, EntryHash: tc.head.EntryHash, LogRef: ref}
			assert.Equal(t, want, *status.Head)
		})
	}
}

// TestAgentStatusPendingAttempts: a row whose appends failed is listed with
// its attempts and when it was queued.
func TestAgentStatusPendingAttempts(t *testing.T) {
	r, _, store := transitionRegistry(t)
	agent := store.agents["alice.agents.example.test"]
	queued := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	row := &PendingEntry{Sequence: 0, Type: dnsidlog.LogEventIssuance, Entry: []byte(`{}`), MarkedAt: queued, Attempts: 3, LastError: "the log refuses"}
	status := r.agentStatus(agent, []*PendingEntry{row})
	require.Len(t, status.Pending, 1)
	got := status.Pending[0]
	assert.Equal(t, 3, got.Attempts)
	assert.Equal(t, queued, got.QueuedAt)
	assert.Equal(t, dnsidcrypto.EntryHash([]byte(`{}`)), got.EntryHash)
	assert.Equal(t, DNSPending, status.DNS)
}
