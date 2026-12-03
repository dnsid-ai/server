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
	"context"
	"errors"
	"sync/atomic"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// TestGet reads an agent back through the lifecycle, under any spelling
// of its name.
func TestGet(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)
	created, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "alice.agents.example.test", DisplayName: "Alice", OperationalKey: key})
	require.NoError(t, err)

	agent, err := r.Get(context.Background(), "Alice.Agents.Example.Test.")
	require.NoError(t, err)
	assert.Equal(t, created.FQDN, agent.FQDN, "the name is normalised before the lookup")
	assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
	assert.Equal(t, "Alice", agent.DisplayName)
	assert.WithinDuration(t, t0, agent.CreatedAt, 0)

	// Move the agent on by hand, as step 5.3's activation will.
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t1))
	require.NoError(t, store.UpdateAgent(context.Background(), agent))

	agent, err = r.Get(context.Background(), "alice.agents.example.test")
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
	assert.WithinDuration(t, t0, agent.CreatedAt, 0, "the creation time does not move with the state")
	assert.WithinDuration(t, t1, agent.LastTransitionAt, 0)
}

func TestGetRefusals(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})

	_, err := r.Get(context.Background(), "nobody.agents.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	_, err = r.Get(context.Background(), "not a name")
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	_, err = r.Get(context.Background(), "")
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.Get(ctx, "nobody.agents.example.test")
	assert.ErrorIs(t, err, context.Canceled)
}

// TestStatusAndListRevokedWithIssuanceQueued: an agent revoked while its
// ISSUANCE waits in the journal is REVOKED with both entries pending, by
// status and by list.
func TestStatusAndListRevokedWithIssuanceQueued(t *testing.T) {
	ctx := context.Background()
	l := &faultyLog{Log: openLog(t), lookupErr: context.DeadlineExceeded}
	r, _, _, entry := recovering(t, l, registry.NewMemoryJournal())
	_, err := r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	answer, err := r.Revoke(ctx, recordFQDN, "", "keyCompromise")
	_, pending := answered(t, r, answer)
	require.NoError(t, err)
	require.True(t, pending, "the log is down, so both entries wait")

	status, err := r.Status(ctx, recordFQDN)
	require.NoError(t, err)
	statuses, err := r.List(ctx, registry.ListQuery{Limit: 10})
	require.NoError(t, err)
	require.Len(t, statuses, 1)
	for name, got := range map[string]*registry.AgentStatus{"status": status, "list": statuses[0]} {
		assert.Equalf(t, dnsidlog.AgentStateRevoked, got.Agent.State, "%s state", name)
		assert.Equalf(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance, dnsidlog.LogEventRevocation}, pendingTypes(got), "%s pending", name)
		assert.Equalf(t, registry.DNSPending, got.DNS, "%s dns", name)
		assert.Equalf(t, 1, got.Pending[0].Attempts, "%s: the failed lookup is counted", name)
	}
}

// pendingTypes is the types of the status's pending entries, in order.
func pendingTypes(status *registry.AgentStatus) []dnsidlog.LogEventType {
	types := []dnsidlog.LogEventType{}
	for _, p := range status.Pending {
		types = append(types, p.Type)
	}
	return types
}

// straddlingJournal runs after once, the next time Pending or List
// returns after it is set: between a read's journal read and its store
// read.
type straddlingJournal struct {
	registry.Journal
	after atomic.Pointer[func()]
}

func (j *straddlingJournal) Pending(ctx context.Context, fqdn string) ([]*registry.PendingEntry, error) {
	queue, err := j.Journal.Pending(ctx, fqdn)
	if f := j.after.Swap(nil); f != nil {
		(*f)()
	}
	return queue, err
}

func (j *straddlingJournal) List(ctx context.Context) ([]*registry.PendingEntry, error) {
	list, err := j.Journal.List(ctx)
	if f := j.after.Swap(nil); f != nil {
		(*f)()
	}
	return list, err
}

// TestStatusAndListStraddleAReregistration: a name registered again
// between a read's two reads answers one agent's status, never the ended
// agent with the new one's ISSUANCE pending or the new agent with the
// ended one's REVOCATION pending.
func TestStatusAndListStraddleAReregistration(t *testing.T) {
	ctx := context.Background()
	reads := map[string]func(r *registry.Registry) (*registry.AgentStatus, error){
		"status": func(r *registry.Registry) (*registry.AgentStatus, error) { return r.Status(ctx, recordFQDN) },
		"list": func(r *registry.Registry) (*registry.AgentStatus, error) {
			statuses, err := r.List(ctx, registry.ListQuery{States: []dnsidlog.AgentState{dnsidlog.AgentStateProvisioning}})
			if err != nil || len(statuses) != 1 {
				return nil, errors.Join(err, errors.New("the list does not hold one agent"))
			}
			return statuses[0], nil
		},
	}
	for name, read := range reads {
		t.Run(name+" as the new agent journals its ISSUANCE", func(t *testing.T) {
			j := &straddlingJournal{Journal: registry.NewMemoryJournal()}
			s := newRevoking(t, openLog(t), j)
			_, err := s.r.Cancel(ctx, recordFQDN, "")
			require.NoError(t, err)
			var agent *registry.Agent
			reregistered := func() {
				var entry []byte
				agent, entry, err = s.reregister(t)
				require.NoError(t, err)
				_, err = s.r.Submit(ctx, recordFQDN, entry)
				require.NoError(t, err)
			}
			j.after.Store(&reregistered)
			status, err := read(s.r)
			require.NoError(t, err)
			assert.Equal(t, agent.StreamID, status.Agent.StreamID, "the new agent")
			assert.Empty(t, status.Pending, "as read before its submit")
			assert.Equal(t, registry.DNSNone, status.DNS, "the new agent's row was not read")
		})
		t.Run(name+" as the ended agent's last row leaves", func(t *testing.T) {
			j := &straddlingJournal{Journal: registry.NewMemoryJournal()}
			l := &faultyLog{Log: openLog(t)}
			s := newRevoking(t, l, j)
			s.activate(t)
			l.appendErr = errors.New("the log refuses the entry")
			answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
			_, pending := answered(t, s.r, answer)
			require.NoError(t, err)
			require.True(t, pending)
			var agent *registry.Agent
			reregistered := func() {
				left, err := s.r.ResumePending(ctx)
				require.NoError(t, err)
				require.Empty(t, left)
				agent, _, err = s.reregister(t)
				require.NoError(t, err)
			}
			j.after.Store(&reregistered)
			status, err := read(s.r)
			require.NoError(t, err)
			assert.Equal(t, agent.StreamID, status.Agent.StreamID, "the new agent")
			assert.Equal(t, dnsidlog.AgentStateProvisioning, status.Agent.State)
			assert.Empty(t, status.Pending, "the ended agent's row is not the new agent's")
			assert.Equal(t, registry.DNSNone, status.DNS, "nor does it make the new agent's DNS pending")
		})
	}
}

// TestListAReusedName: with a name's ended registration and its new one
// on one page, the new one's queued ISSUANCE is its own, not the ended
// one's.
func TestListAReusedName(t *testing.T) {
	ctx := context.Background()
	l := &faultyLog{Log: openLog(t)}
	s := newRevoking(t, l, registry.NewMemoryJournal())
	s.activate(t)
	answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
	_, pending := answered(t, s.r, answer)
	require.NoError(t, err)
	require.False(t, pending)
	agent, entry, err := s.reregister(t)
	require.NoError(t, err)
	l.appendErr = errors.New("the log refuses the entry")
	_, err = s.r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)

	statuses, err := s.r.List(ctx, registry.ListQuery{
		States: []dnsidlog.AgentState{dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateRevoked},
	})
	require.NoError(t, err)
	require.Len(t, statuses, 2, "both registrations of the name")
	for _, status := range statuses {
		if status.Agent.StreamID == agent.StreamID {
			assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance}, pendingTypes(status), "the new agent's ISSUANCE")
			continue
		}
		assert.Equal(t, dnsidlog.AgentStateRevoked, status.Agent.State, "the ended agent")
		assert.Empty(t, status.Pending, "the new agent's ISSUANCE is not the ended agent's")
		assert.Equal(t, registry.DNSWithdrawn, status.DNS)
	}
}
