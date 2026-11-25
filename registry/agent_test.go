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

package registry_test

import (
	"slices"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

var (
	t0 = time.Date(2026, time.October, 14, 12, 0, 0, 0, time.UTC)
	t1 = t0.Add(time.Minute)
)

type transition struct {
	name     string
	from, to dnsidlog.AgentState
}

// allowed is every transition the table permits. Every other pair of states
// must be refused, which includes every move into or out of VERIFYING, a
// state this registry never enters.
var allowed = []transition{
	{"pending provisions", dnsidlog.AgentStatePending, dnsidlog.AgentStateProvisioning},
	{"provisioning activates", dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateActive},
	{"active retires", dnsidlog.AgentStateActive, dnsidlog.AgentStateRetired},
	{"pending revokes", dnsidlog.AgentStatePending, dnsidlog.AgentStateRevoked},
	{"provisioning revokes", dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateRevoked},
	{"active revokes", dnsidlog.AgentStateActive, dnsidlog.AgentStateRevoked},
}

// reasons is every REVOCATION reason code the specification defines, as
// dnsid-go accepts them.
var reasons = []string{"keyCompromise", "policyViolation", "superseded", "cessationOfOperation"}

func isAllowed(from, to dnsidlog.AgentState) bool {
	return slices.ContainsFunc(allowed, func(tc transition) bool {
		return tc.from == from && tc.to == to
	})
}

// agentIn returns an agent in state s. It builds the agent directly instead
// of walking the lifecycle, so a case does not depend on the transitions it
// tests.
func agentIn(s dnsidlog.AgentState) *registry.Agent {
	return &registry.Agent{FQDN: "agent.example.test", State: s, LastTransitionAt: t0}
}

func TestNewAgent(t *testing.T) {
	a := registry.NewAgent("agent.example.test", t0)
	assert.Equal(t, "agent.example.test", a.FQDN)
	assert.Equal(t, dnsidlog.AgentStatePending, a.State)
	assert.WithinDuration(t, t0, a.CreatedAt, 0)
	assert.WithinDuration(t, t0, a.LastTransitionAt, 0)
	assert.Empty(t, a.RevocationReason)
}

// TestAgentTransition walks every pair of states and expects exactly the
// allowed table to succeed. Moves to REVOKED go through Revoke, which
// TestAgentRevoke covers the same way.
func TestAgentTransition(t *testing.T) {
	checked := 0
	for _, from := range dnsidlog.AgentStates() {
		for _, to := range dnsidlog.AgentStates() {
			if to == dnsidlog.AgentStateRevoked {
				continue
			}
			checked++
			t.Run(string(from)+" to "+string(to), func(t *testing.T) {
				a := agentIn(from)
				err := a.Transition(to, t1)
				if isAllowed(from, to) {
					require.NoErrorf(t, err, "Transition(%s) from %s", to, from)
					assert.Equal(t, to, a.State)
					assert.WithinDuration(t, t1, a.LastTransitionAt, 0)
					return
				}
				var te *registry.TransitionError
				require.ErrorAsf(t, err, &te, "Transition(%s) from %s", to, from)
				assert.Equal(t, from, te.From)
				assert.Equal(t, to, te.To)
				assert.Equal(t, from, a.State, "State after refusal")
				assert.WithinDuration(t, t0, a.LastTransitionAt, 0, "LastTransitionAt after refusal")
			})
		}
	}
	assert.Equal(t, 6*5, checked, "pairs checked")
}

func TestAgentTransitionToRevokedNeedsReason(t *testing.T) {
	for _, from := range dnsidlog.AgentStates() {
		t.Run(string(from), func(t *testing.T) {
			a := agentIn(from)
			require.ErrorIsf(t, a.Transition(dnsidlog.AgentStateRevoked, t1), registry.ErrRevocationNeedsReason, "Transition(REVOKED) from %s", from)
			assert.Equal(t, from, a.State, "State after refusal")
		})
	}
}

func TestAgentRevoke(t *testing.T) {
	for _, from := range dnsidlog.AgentStates() {
		for _, reason := range reasons {
			t.Run(string(from)+" "+reason, func(t *testing.T) {
				a := agentIn(from)
				err := a.Revoke(reason, t1)
				if isAllowed(from, dnsidlog.AgentStateRevoked) {
					require.NoErrorf(t, err, "Revoke from %s", from)
					assert.Equal(t, dnsidlog.AgentStateRevoked, a.State)
					assert.Equal(t, reason, a.RevocationReason)
					assert.WithinDuration(t, t1, a.LastTransitionAt, 0)
					return
				}
				var te *registry.TransitionError
				require.ErrorAsf(t, err, &te, "Revoke from %s", from)
				assert.Equal(t, from, a.State, "State after refusal")
				assert.Empty(t, a.RevocationReason, "RevocationReason after refusal")
			})
		}
	}
}

func TestAgentRevokeInvalidReason(t *testing.T) {
	for _, reason := range []string{"", "owner_request", "key_compromise", "KEYCOMPROMISE"} {
		t.Run(reason, func(t *testing.T) {
			a := agentIn(dnsidlog.AgentStateActive)
			require.ErrorIsf(t, a.Revoke(reason, t1), registry.ErrInvalidRevocationReason, "Revoke(%q)", reason)
			assert.Equal(t, dnsidlog.AgentStateActive, a.State, "State after refusal")
			assert.Empty(t, a.RevocationReason, "RevocationReason after refusal")
		})
	}
}

func TestAgentLifecycleWalk(t *testing.T) {
	a := registry.NewAgent("agent.example.test", t0)
	steps := []dnsidlog.AgentState{
		dnsidlog.AgentStateProvisioning,
		dnsidlog.AgentStateActive,
		dnsidlog.AgentStateRetired,
	}
	for i, to := range steps {
		require.NoErrorf(t, a.Transition(to, t0.Add(time.Duration(i+1)*time.Minute)), "step %d to %s", i, to)
	}
	var te *registry.TransitionError
	assert.ErrorAs(t, a.Revoke("keyCompromise", t1), &te, "Revoke after RETIRED")
}

func TestTransitionErrorMessage(t *testing.T) {
	err := &registry.TransitionError{From: dnsidlog.AgentStateRetired, To: dnsidlog.AgentStateActive}
	assert.EqualError(t, err, "registry: transition RETIRED to ACTIVE refused")
}
