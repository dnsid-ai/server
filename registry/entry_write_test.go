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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/components/tlog/tessera"
	dnsidcrypto "github.com/dnsid-ai/server/crypto"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/registry/journal"
	"github.com/dnsid-ai/server/testkeys"
)

// faultyLog injects append, readback and post-append failures into a real log.
// Wedged log calls wait for cancellation; broken fails every operation.
type faultyLog struct {
	*tessera.Log
	appendErr, afterErr, lookupErr error
	broken                         error
	started, release               chan struct{}
	findStarted, findRelease       chan struct{}
	wedged                         bool
	appends, finds                 atomic.Int32
}

func (l *faultyLog) Size(ctx context.Context) (uint64, error) {
	if l.broken != nil {
		return 0, l.broken
	}
	if l.wedged {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	return l.Log.Size(ctx)
}

func (l *faultyLog) Append(ctx context.Context, entry []byte) (uint64, error) {
	if l.wedged {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	if l.started != nil {
		l.started <- struct{}{}
		<-l.release
	}
	if l.broken != nil {
		return 0, l.broken
	}
	if err := l.appendErr; err != nil {
		l.appendErr = nil
		return 0, err
	}
	l.appends.Add(1)
	index, err := l.Log.Append(ctx, entry)
	if err == nil && l.afterErr != nil {
		err, l.afterErr = l.afterErr, nil
	}
	return index, err
}

func (l *faultyLog) Find(ctx context.Context, fqdn string, from, limit uint64) ([]registry.LoggedEntry, error) {
	l.finds.Add(1)
	if l.lookupErr != nil {
		return nil, l.lookupErr
	}
	if l.broken != nil {
		return nil, l.broken
	}
	if l.wedged {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if l.findStarted != nil {
		l.findStarted <- struct{}{}
		<-l.findRelease
	}
	return l.Log.Find(ctx, fqdn, from, limit)
}

// faultyJournal is a journal whose Complete, RecordAttempt, Pending and
// List fail while their count is above zero, counting down.
type faultyJournal struct {
	registry.Journal
	completeFails, recordFails, pendingFails, listFails atomic.Int32
	// pendingPasses is how many Pending calls succeed before pendingFails.
	pendingPasses          atomic.Int32
	putStarted, putRelease chan struct{}
}

func (j *faultyJournal) List(ctx context.Context) ([]*registry.PendingEntry, error) {
	if countDown(&j.listFails) {
		return nil, errJournalDown
	}
	return j.Journal.List(ctx)

}

func (j *faultyJournal) Put(ctx context.Context, e *registry.PendingEntry) error {
	if j.putStarted != nil {
		j.putStarted <- struct{}{}
		<-j.putRelease
	}
	return j.Journal.Put(ctx, e)
}

func (j *faultyJournal) Complete(ctx context.Context, fqdn string, seq, index uint64) error {
	if countDown(&j.completeFails) {
		return errJournalDown
	}
	return j.Journal.Complete(ctx, fqdn, seq, index)
}

func (j *faultyJournal) RecordAttempt(ctx context.Context, fqdn string, seq uint64, cause error) error {
	if countDown(&j.recordFails) {
		return errJournalDown
	}
	return j.Journal.RecordAttempt(ctx, fqdn, seq, cause)
}

func (j *faultyJournal) Pending(ctx context.Context, fqdn string) ([]*registry.PendingEntry, error) {
	if !countDown(&j.pendingPasses) && countDown(&j.pendingFails) {
		return nil, errJournalDown
	}
	return j.Journal.Pending(ctx, fqdn)
}

// racingJournal runs beforePending once, the next time Pending is called
// after it is set, before the read.
type racingJournal struct {
	registry.Journal
	beforePending atomic.Pointer[func()]
}

func (j *racingJournal) Pending(ctx context.Context, fqdn string) ([]*registry.PendingEntry, error) {
	if f := j.beforePending.Swap(nil); f != nil {
		(*f)()
	}
	return j.Journal.Pending(ctx, fqdn)
}

var (
	errJournalDown = errors.New("the journal is down")
	errStoreDown   = errors.New("the store is down")
)

// faultyStore wraps a store: once passes UpdateAgent calls have gone
// through, it fails with errStoreDown while fails is above zero, both
// counting down, in a transaction or out of one. GetAgent outside one
// fails while getFails is above zero.
type faultyStore struct {
	registry.Store
	passes, fails *atomic.Int32
	getFails      atomic.Int32
}

func newFaultyStore(t *testing.T) *faultyStore {
	return &faultyStore{Store: memoryStore(t), passes: new(atomic.Int32), fails: new(atomic.Int32)}
}

func (s *faultyStore) GetAgent(ctx context.Context, fqdn string) (*registry.Agent, error) {
	if countDown(&s.getFails) {
		return nil, errStoreDown
	}
	return s.Store.GetAgent(ctx, fqdn)
}

func (s *faultyStore) UpdateAgent(ctx context.Context, a *registry.Agent) error {
	if !countDown(s.passes) && countDown(s.fails) {
		return errStoreDown
	}
	return s.Store.UpdateAgent(ctx, a)
}

func (s *faultyStore) InTransaction(ctx context.Context, fn func(tx registry.Store) error) error {
	return s.Store.InTransaction(ctx, func(tx registry.Store) error { return fn(&faultyStore{Store: tx, passes: s.passes, fails: s.fails}) })
}

// countDown takes one from n and reports true while n was above zero.
func countDown(n *atomic.Int32) bool {
	for {
		v := n.Load()
		if v <= 0 {
			return false
		}
		if n.CompareAndSwap(v, v-1) {
			return true
		}
	}
}

// queueOf is the agent's queue in the journal.
func queueOf(t *testing.T, j registry.Journal) []*registry.PendingEntry {
	t.Helper()
	queue, err := j.Pending(context.Background(), recordFQDN)
	require.NoError(t, err)
	return queue
}

// queueTypes is the types in the agent's queue, in order.
func queueTypes(t *testing.T, j registry.Journal) []dnsidlog.LogEventType {
	t.Helper()
	var types []dnsidlog.LogEventType
	for _, e := range queueOf(t, j) {
		types = append(types, e.Type)
	}
	return types
}

// assertLogSize checks the integrated local log, independently of publication.
func assertLogSize(t *testing.T, l registry.TransparencyLog, want uint64) {
	t.Helper()
	size, err := l.Size(context.Background())
	require.NoError(t, err)
	assert.Equal(t, want, size, "entries in the log")
}

// recovering is a registry over l and j with one agent registered, its
// ISSUANCE entry prepared, and the countersigned entry to submit.
func recovering(t *testing.T, l registry.TransparencyLog, j registry.Journal) (*registry.Registry, *recordingProvider, registry.Store, []byte) {
	t.Helper()
	return recoveringOn(t, memoryStore(t), l, j)
}

// recoveringOn is recovering over store.
func recoveringOn(t *testing.T, store registry.Store, l registry.TransparencyLog, j registry.Journal) (*registry.Registry, *recordingProvider, registry.Store, []byte) {
	t.Helper()
	return recoveringWith(t, store, l, j, nil)
}

// recoveringAt is recovering on the clock now.
func recoveringAt(t *testing.T, l registry.TransparencyLog, j registry.Journal, now func() time.Time) (*registry.Registry, *recordingProvider, registry.Store, []byte) {
	t.Helper()
	return recoveringWith(t, memoryStore(t), l, j, now)
}

// recoveringWith is recovering over store on the clock now, t0 when nil.
func recoveringWith(t *testing.T, store registry.Store, l registry.TransparencyLog, j registry.Journal, now func() time.Time) (*registry.Registry, *recordingProvider, registry.Store, []byte) {
	t.Helper()
	provider := &recordingProvider{Provider: dnsmemory.New("agents.example.test")}
	r := newRegistry(t, store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: provider, TransparencyLog: l, Journal: j, Now: now})
	key, _ := publicJWK(t)
	_, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	prepared, err := r.PreparedIssuance(context.Background(), recordFQDN)
	require.NoError(t, err)
	return r, provider, store, countersign(t, entryLR(t, prepared), prepared, operationalProvider(t))
}

// agentState is the stored agent's state and whether it has a chain head,
// which its ISSUANCE starts.
func agentState(t *testing.T, store registry.Store) (dnsidlog.AgentState, bool) {
	t.Helper()
	agent, err := store.GetAgent(context.Background(), recordFQDN)
	require.NoError(t, err)
	return agent.State, agent.Head != nil
}

// TestActivateRecovers: a submit writes nothing to the store, so it is
// acknowledged once journaled; the same bytes answer queued from the
// queue until the entry is finished, a background resume that fails
// leaves the row for the pass, and busy answers only a submit not yet
// journaled.
func TestActivateRecovers(t *testing.T) {
	ctx := context.Background()
	finishedByPass := func(t *testing.T, r *registry.Registry, entry []byte) {
		t.Helper()
		again, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, registry.SubmissionQueued, again.State, "the same bytes before the pass")
		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left, "the pass finishes the entry")
		result, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, registry.SubmissionLogged, result.State)
		assert.Equal(t, uint64(0), result.Index)
	}

	t.Run("a first submit writes nothing to the store", func(t *testing.T) {
		store := newFaultyStore(t)
		j := registry.NewMemoryJournal()
		r, _, _, entry := recoveringOn(t, store, openLog(t), j)
		store.fails.Store(1 << 30)
		result, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, registry.SubmissionQueued, result.State)
		assert.Equal(t, dnsidcrypto.EntryHash(entry), result.EntryHash)
		state, issued := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, state)
		assert.False(t, issued)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance}, queueTypes(t, j))
	})
	t.Run("the same bytes before the append", func(t *testing.T) {
		r, _, _, entry := recovering(t, openLog(t), nil)
		_, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		again, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, registry.SubmissionQueued, again.State, "answered from the queue")
		assert.Equal(t, dnsidcrypto.EntryHash(entry), again.EntryHash)
		_, err = r.Submit(ctx, recordFQDN, []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrPreparationMismatch)
	})
	t.Run("the finish fails, then a restart", func(t *testing.T) {
		store := newFaultyStore(t)
		l := &faultyLog{Log: openLog(t)}
		j := registry.NewMemoryJournal()
		r, provider, _, entry := recoveringOn(t, store, l, j)
		_, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		store.fails.Store(1)
		pending, err := registry.ResumeNext(ctx, r)
		require.NoError(t, err)
		assert.True(t, pending, "the finish fails")
		assertLogSize(t, l, 1)
		require.Len(t, queueOf(t, j), 1, "the row stays")
		assert.Equal(t, errStoreDown.Error(), queueOf(t, j)[0].LastError)

		restarted := newRegistry(t, store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: provider, TransparencyLog: l, Journal: j})
		left, err := restarted.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		state, issued := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateActive, state)
		assert.True(t, issued)
		assert.Equal(t, int32(1), l.appends.Load(), "the registry finds the existing bytes")
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventIssuance), 1)
	})
	t.Run("append errors", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		j := registry.NewMemoryJournal()
		r, _, store, entry := recovering(t, l, j)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, errStillPending, "the background resume fails")
		state, issued := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, state)
		assert.False(t, issued)
		queue := queueOf(t, j)
		require.Len(t, queue, 1, "the entry stays in the journal")
		assert.Equal(t, entry, queue[0].Entry)
		assert.Equal(t, 1, queue[0].Attempts)

		finishedByPass(t, r, entry)
		assert.Empty(t, queueOf(t, j))
		assertLogSize(t, l, 1)
	})
	t.Run("the submit publishes before the append", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		r, provider, store, entry := recovering(t, l, nil)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, errStillPending, "the append fails")
		assert.Len(t, provider.Lookup("_dnsid."+recordFQDN), 1, "published once journaled")
		assert.Len(t, provider.Lookup(recordFQDN), 1)
		state, _ := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, state)
		assertLogSize(t, l, 0)
	})
	t.Run("the publish fails", func(t *testing.T) {
		l := openLog(t)
		j := registry.NewMemoryJournal()
		r, provider, store, entry := recovering(t, l, j)
		provider.refuse = assert.AnError
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, errStillPending, "the row waits for DNS")
		state, issued := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateActive, state, "the log is not held back by DNS")
		assert.True(t, issued)
		assertLogSize(t, l, 1)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance}, queueTypes(t, j), "the row stays")
		assert.Empty(t, provider.Lookup("_dnsid."+recordFQDN))

		provider.refuse = nil
		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left, "the pass publishes and completes the row")
		assert.Equal(t, 1, provider.publishes)
		assert.Len(t, provider.Lookup("_dnsid."+recordFQDN), 1)
		assertLogSize(t, l, 1)
	})
	t.Run("a crash between the publish and the complete", func(t *testing.T) {
		j := &faultyJournal{Journal: registry.NewMemoryJournal()}
		r, provider, _, entry := recovering(t, openLog(t), j)
		j.completeFails.Store(1)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, errStillPending)
		assert.Equal(t, 1, provider.publishes)

		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Equal(t, 2, provider.publishes, "the next run publishes once more")
		assert.Len(t, provider.Lookup("_dnsid."+recordFQDN), 1)
	})
	t.Run("append lands and reports an error", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), afterErr: assert.AnError}
		r, _, store, entry := recovering(t, l, nil)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, errStillPending)

		finishedByPass(t, r, entry)
		assert.Equal(t, int32(1), l.appends.Load(), "the registry finds the append whose response was lost")
		assertLogSize(t, l, 1)
		state, _ := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateActive, state)
	})
	t.Run("slow append", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), started: make(chan struct{}, 1), release: make(chan struct{})}
		r, _, _, entry := recovering(t, l, nil)
		result, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		require.Equal(t, registry.SubmissionQueued, result.State)
		done := make(chan error)
		go func() {
			_, err := registry.ResumeNext(ctx, r)
			done <- err
		}()
		<-l.started
		again, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err, "a duplicate during the append is not busy")
		assert.Equal(t, registry.SubmissionQueued, again.State)
		_, err = r.Submit(ctx, recordFQDN, []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrPreparationMismatch, "other bytes meanwhile")
		waitCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		defer cancel()
		_, err = registry.ResumeAcknowledged(waitCtx, r, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrEntryBusy)
		assert.ErrorIs(t, err, context.DeadlineExceeded, "the background append waits for the claim until its context ends")
		acknowledged := make(chan error)
		go func() {
			pending, err := registry.ResumeAcknowledged(ctx, r, recordFQDN)
			assert.False(t, pending)
			acknowledged <- err
		}()
		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Len(t, left, 1, "the pass skips the agent the resume holds")
		close(l.release)
		require.NoError(t, <-done)
		require.NoError(t, <-acknowledged, "the waiting append finds the entry finished")
		assertLogSize(t, l, 1)
	})

	// The finish lands between a reader's two reads. Both read the queue
	// first, so the row's removal cannot hide an entry the store has not
	// accepted yet, and a status read answers the finished head.
	for _, read := range []struct {
		name string
		read func(t *testing.T, r *registry.Registry, entry []byte)
	}{
		{"a duplicate as the entry finishes", func(t *testing.T, r *registry.Registry, entry []byte) {
			result, err := r.Submit(ctx, recordFQDN, entry)
			require.NoError(t, err, "not busy")
			assert.Equal(t, registry.SubmissionLogged, result.State)
		}},
		{"a status read as the entry finishes", func(t *testing.T, r *registry.Registry, _ []byte) {
			status, err := r.Status(ctx, recordFQDN)
			require.NoError(t, err)
			assert.NotNil(t, status.Head, "the ISSUANCE is finished")
			assert.Empty(t, status.Pending)
			assert.Equal(t, dnsidlog.AgentStateActive, status.Agent.State)
			assert.False(t, status.Agent.Cancelled)
		}},
	} {
		t.Run(read.name, func(t *testing.T) {
			l := &faultyLog{Log: openLog(t), started: make(chan struct{}, 1), release: make(chan struct{})}
			j := &racingJournal{Journal: registry.NewMemoryJournal()}
			r, _, _, entry := recovering(t, l, j)
			_, err := r.Submit(ctx, recordFQDN, entry)
			require.NoError(t, err)
			done := make(chan error)
			go func() {
				_, err := registry.ResumeNext(ctx, r)
				done <- err
			}()
			<-l.started
			finish := func() {
				close(l.release)
				require.NoError(t, <-done)
			}
			j.beforePending.Store(&finish)
			read.read(t, r, entry)
			assert.Empty(t, queueOf(t, j), "the resume finished meanwhile")
		})
	}
	t.Run("a second first submit waits for the journal write", func(t *testing.T) {
		j := &faultyJournal{Journal: registry.NewMemoryJournal(), putStarted: make(chan struct{}, 1), putRelease: make(chan struct{})}
		r, _, _, entry := recovering(t, openLog(t), j)
		done := make(chan error)
		go func() {
			_, err := r.Submit(ctx, recordFQDN, entry)
			done <- err
		}()
		<-j.putStarted
		ended, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		defer cancel()
		_, err := r.Submit(ended, recordFQDN, entry)
		assert.ErrorIs(t, err, registry.ErrEntryBusy, "a submit whose context ends while it waits")
		waited := make(chan *registry.Submission)
		go func() {
			result, err := r.Submit(ctx, recordFQDN, entry)
			assert.NoError(t, err)
			waited <- result
		}()
		close(j.putRelease)
		require.NoError(t, <-done)
		result := <-waited
		require.NotNil(t, result)
		assert.Equal(t, registry.SubmissionQueued, result.State, "a waiting submit answers the bytes journaled")
	})
	t.Run("a full channel drops the name and the pass finishes it", func(t *testing.T) {
		l := openLog(t)
		r, _, _, entry := recovering(t, l, nil)
		registry.DropAcknowledged(r)
		result, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		require.Equal(t, registry.SubmissionQueued, result.State)
		finishedByPass(t, r, entry)
		assertLogSize(t, l, 1)
	})
	t.Run("row left after the finish", func(t *testing.T) {
		l := openLog(t)
		j := registry.NewMemoryJournal()
		r, _, store, entry := recovering(t, l, j)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.NoError(t, err)
		require.NoError(t, j.Put(ctx, &registry.PendingEntry{FQDN: recordFQDN, Type: dnsidlog.LogEventIssuance, Entry: entry, MarkedAt: t0}))

		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left, "the row is completed")
		assertLogSize(t, l, 1)
		state, _ := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateActive, state)
	})
	t.Run("contradicted", func(t *testing.T) {
		l := openLog(t)
		j := registry.NewMemoryJournal()
		r, _, _, entry := recovering(t, l, j)
		const nobody = "nobody.agents.example.test"
		require.NoError(t, j.Put(ctx, &registry.PendingEntry{FQDN: nobody, Type: dnsidlog.LogEventIssuance, Entry: entry, MarkedAt: t0}))

		for range 2 {
			left, err := r.ResumePending(ctx)
			require.NoError(t, err)
			require.Len(t, left, 1, "the row stays on every run")
			assert.Equal(t, nobody, left[0].FQDN)
			assert.Equal(t, registry.ErrAgentNotFound.Error(), left[0].LastError)
		}
		assertLogSize(t, l, 0)
	})
	t.Run("another entry while in flight", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		r, _, _, entry := recovering(t, l, nil)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, errStillPending)
		_, err = r.Submit(ctx, recordFQDN, []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrPreparationMismatch)
	})
	t.Run("resubmission fails", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		j := registry.NewMemoryJournal()
		r, _, store, entry := recovering(t, l, j)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, errStillPending)

		l.lookupErr = assert.AnError
		pending, err := registry.ResumeAcknowledged(ctx, r, recordFQDN)
		require.NoError(t, err)
		assert.True(t, pending)
		queue := queueOf(t, j)
		require.Len(t, queue, 1)
		assert.Equal(t, 2, queue[0].Attempts)
		assert.Equal(t, assert.AnError.Error(), queue[0].LastError)
		assertLogSize(t, l, 0)
		state, _ := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, state)

		l.lookupErr = nil
		finishedByPass(t, r, entry)
		assertLogSize(t, l, 1)
	})
}

// TestResumeOnStart: a registry over the store, the journal file and the
// log as a crash left them finishes the entry from the journal's bytes,
// appending it only when the log does not hold it.
func TestResumeOnStart(t *testing.T) {
	ctx := context.Background()
	for _, landed := range []bool{false, true} {
		name := map[bool]string{false: "entry absent", true: "entry appended"}[landed]
		t.Run(name, func(t *testing.T) {
			data := t.TempDir()
			dir, keyFile, witnessFile, journalFile := filepath.Join(data, "log"), filepath.Join(data, "log.key"), filepath.Join(data, "log-witness.key"), filepath.Join(data, journal.File)
			openFiles := func() (*tessera.Log, *journal.Journal) {
				l, err := tessera.Open(ctx, tessera.Options{Dir: dir, Prefix: issuancePrefix, Scope: "public", LogKeyFile: keyFile, WitnessKeyFile: witnessFile})
				require.NoError(t, err)
				j, err := journal.Open(journalFile)
				require.NoError(t, err)
				return l, j
			}

			first, firstJournal := openFiles()
			faulty := &faultyLog{Log: first, appendErr: assert.AnError}
			if landed {
				faulty.appendErr, faulty.afterErr = nil, assert.AnError
			}
			before, provider, store, entry := recovering(t, faulty, firstJournal)
			_, err := activate(ctx, before, recordFQDN, entry)
			require.ErrorIs(t, err, errStillPending)
			require.NoError(t, first.Close(ctx))
			require.NoError(t, firstJournal.Close())

			l, j := openFiles()
			t.Cleanup(func() { _ = l.Close(ctx); _ = j.Close() })
			r := newRegistry(t, store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: provider, TransparencyLog: l, Journal: j})
			left, err := r.ResumePending(ctx)
			require.NoError(t, err)
			assert.Empty(t, left)
			state, issued := agentState(t, store)
			assert.Equal(t, dnsidlog.AgentStateActive, state)
			assert.True(t, issued)
			assertLogSize(t, l, 1)
			found, err := l.Find(ctx, recordFQDN, 0, 0)
			require.NoError(t, err)
			assert.Equal(t, []registry.LoggedEntry{{Index: 0, Entry: entry}}, found, "the log holds the journal's bytes once")
		})
	}
}

// TestResumeOnTicker: an append that fails once is finished by the
// periodic pass with no client retry.
func TestResumeOnTicker(t *testing.T) {
	ctx := context.Background()
	l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
	j := registry.NewMemoryJournal()
	r, _, store, entry := recovering(t, l, j)
	_, err := activate(ctx, r, recordFQDN, entry)
	require.ErrorIs(t, err, errStillPending)

	left, err := r.ResumePending(ctx)
	require.NoError(t, err)
	assert.Empty(t, left)
	list, err := j.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, list, "the journal is empty")
	state, _ := agentState(t, store)
	assert.Equal(t, dnsidlog.AgentStateActive, state)
	assertLogSize(t, l, 1)
}

// TestRun: Run appends an acknowledged entry with no other call, warns
// nothing when every pass finishes, and returns once ctx ends.
func TestRun(t *testing.T) {
	ctx := context.Background()
	l := openLog(t)
	r, _, store, entry := recovering(t, l, nil)
	logs := applyTextLogger(r)
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(runCtx, time.Hour)
	}()

	result, err := r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	require.Equal(t, registry.SubmissionQueued, result.State)
	assert.Eventually(t, func() bool {
		state, _ := agentState(t, store)
		return state == dnsidlog.AgentStateActive
	}, 5*time.Second, 10*time.Millisecond)
	assertLogSize(t, l, 1)

	stop()
	<-done
	assert.Empty(t, logs.String(), "no pass left an entry")
}

// TestRunWarns: an entry a pass cannot finish is one warning line on the
// applied logger, in key=value form.
func TestRunWarns(t *testing.T) {
	ctx := context.Background()
	pending := registry.NewMemoryJournal()
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", DNSProvider: dnsmemory.New("agents.example.test"), Journal: pending})
	logs := applyTextLogger(r)
	key, _ := publicJWK(t)
	agent, err := r.Create(ctx, registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	require.NoError(t, pending.Put(ctx, &registry.PendingEntry{FQDN: agent.FQDN, Type: dnsidlog.LogEventMigration, Entry: []byte("entry"), MarkedAt: t0.Add(-time.Hour)}))

	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(runCtx, time.Hour)
	}()
	want := `level=WARN msg="pending log entry" fqdn=` + agent.FQDN + ` seq=0 type=MIGRATION age=1h0m0s attempts=1 last_error="registry: no finish for a MIGRATION entry"`
	assert.Eventually(t, func() bool { return strings.Contains(logs.String(), want) }, 5*time.Second, 10*time.Millisecond)
	stop()
	<-done
}

// TestRunLogsAttemptFailed: a background append that fails logs its
// attempt at once, before any pass after the first; so does a store read
// that fails before any attempt.
func TestRunLogsAttemptFailed(t *testing.T) {
	ctx := context.Background()
	t.Run("append", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: errors.New("the log refuses the entry")}
		r, _, _, entry := recovering(t, l, nil)
		logs := applyTextLogger(r)
		runCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.Run(runCtx, time.Hour)
		}()
		result, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		require.Equal(t, registry.SubmissionQueued, result.State)
		want := `level=WARN msg="a failure occurred while attempting a log entry" fqdn=` + recordFQDN + ` seq=0 type=ISSUANCE error="the log refuses the entry"` + "\n"
		assert.Eventually(t, func() bool { return strings.Contains(logs.String(), want) }, 5*time.Second, 10*time.Millisecond)
		stop()
		<-done
		assert.Equal(t, 1, strings.Count(logs.String(), "a failure occurred while attempting a log entry"), logs.String())
	})
	t.Run("store read", func(t *testing.T) {
		store := newFaultyStore(t)
		r, _, _, entry := recoveringOn(t, store, openLog(t), nil)
		registry.DropAcknowledged(r)
		_, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		logs := applyTextLogger(r)
		store.getFails.Store(1)
		_, err = r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Equal(t, `level=WARN msg="a failure occurred while attempting a log entry" fqdn=`+recordFQDN+` seq=0 type=ISSUANCE error="the store is down"`+"\n", logs.String())
	})
}

// TestRunLogsJournalFailed: a failed attempt the journal cannot record
// logs both the attempt and the journal's failure, and a queue the
// journal cannot read logs that.
func TestRunLogsJournalFailed(t *testing.T) {
	ctx := context.Background()
	j := &faultyJournal{Journal: registry.NewMemoryJournal()}
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", DNSProvider: dnsmemory.New("agents.example.test"), Journal: j})
	logs := applyTextLogger(r)
	key, _ := publicJWK(t)
	agent, err := r.Create(ctx, registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	require.NoError(t, j.Put(ctx, &registry.PendingEntry{FQDN: agent.FQDN, Type: dnsidlog.LogEventMigration, Entry: []byte("entry"), MarkedAt: t0}))

	t.Run("write", func(t *testing.T) {
		j.recordFails.Store(1)
		_, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Contains(t, logs.String(), `level=ERROR msg="journal write failed" fqdn=`+agent.FQDN+` seq=0 error="the journal is down"`+"\n")
		assert.Contains(t, logs.String(), `level=WARN msg="a failure occurred while attempting a log entry" fqdn=`+agent.FQDN+` seq=0 type=MIGRATION error="registry: no finish for a MIGRATION entry"`+"\n")
	})
	t.Run("read", func(t *testing.T) {
		before := len(logs.String())
		j.pendingFails.Store(1)
		_, err := registry.ResumeAcknowledged(ctx, r, agent.FQDN)
		require.ErrorIs(t, err, errJournalDown)
		assert.Equal(t, `level=ERROR msg="journal read failed" fqdn=`+agent.FQDN+` error="the journal is down"`+"\n", logs.String()[before:])
	})
}

// TestRunCountsAttemptFailed: a failed attempt at an entry counts one
// failure for its type, a run of the resume pending process sets the
// pending gauges from what it leaves, and a run that finishes the entry
// zeroes them.
func TestRunCountsAttemptFailed(t *testing.T) {
	ctx := context.Background()
	now := t0
	l := &faultyLog{Log: openLog(t), appendErr: errors.New("the log refuses the entry")}
	r, _, _, entry := recoveringAt(t, l, nil, func() time.Time { return now })
	registry.DropAcknowledged(r)
	reg := registerMetrics(t, r)
	result, err := r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	require.Equal(t, registry.SubmissionQueued, result.State)

	now = now.Add(time.Minute)
	left, err := r.ResumePending(ctx)
	require.NoError(t, err)
	require.Len(t, left, 1)
	assert.Equal(t, 1.0, counter(t, reg, "dnsid_log_entry_attempt_failures_total", "type", "ISSUANCE"))
	assert.Equal(t, 1.0, gauge(t, reg, "dnsid_pending_log_entries"))
	assert.Equal(t, 60.0, gauge(t, reg, "dnsid_pending_log_entry_oldest_age_seconds"))

	left, err = r.ResumePending(ctx)
	require.NoError(t, err)
	require.Empty(t, left, "the log recovered")
	assert.Equal(t, 1.0, counter(t, reg, "dnsid_log_entry_attempt_failures_total", "type", "ISSUANCE"))
	assert.Equal(t, 0.0, gauge(t, reg, "dnsid_pending_log_entries"))
	assert.Equal(t, 0.0, gauge(t, reg, "dnsid_pending_log_entry_oldest_age_seconds"))
}

// TestRunCountsJournalFailed: a journal that cannot be written counts a
// write failure, one that cannot be read a read failure, and a run whose
// List failed leaves the gauges as they were.
func TestRunCountsJournalFailed(t *testing.T) {
	ctx := context.Background()
	j := &faultyJournal{Journal: registry.NewMemoryJournal()}
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", DNSProvider: dnsmemory.New("agents.example.test"), Journal: j})
	reg := registerMetrics(t, r)
	key, _ := publicJWK(t)
	agent, err := r.Create(ctx, registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	require.NoError(t, j.Put(ctx, &registry.PendingEntry{FQDN: agent.FQDN, Type: dnsidlog.LogEventMigration, Entry: []byte("entry"), MarkedAt: t0.Add(-time.Hour)}))

	t.Run("write", func(t *testing.T) {
		j.recordFails.Store(1)
		_, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1.0, counter(t, reg, "dnsid_journal_failures_total", "op", "write"))
		assert.Equal(t, 1.0, counter(t, reg, "dnsid_log_entry_attempt_failures_total", "type", "MIGRATION"))
		assert.Equal(t, 1.0, gauge(t, reg, "dnsid_pending_log_entries"))
		assert.Equal(t, 3600.0, gauge(t, reg, "dnsid_pending_log_entry_oldest_age_seconds"))
	})
	t.Run("read", func(t *testing.T) {
		j.pendingFails.Store(1)
		_, err := registry.ResumeAcknowledged(ctx, r, agent.FQDN)
		require.ErrorIs(t, err, errJournalDown)
		assert.Equal(t, 1.0, counter(t, reg, "dnsid_journal_failures_total", "op", "read"))
	})
	t.Run("re-read", func(t *testing.T) {
		// resume's own read fails, then the run's re-read of the agent.
		j.pendingFails.Store(2)
		_, err := r.ResumePending(ctx)
		require.ErrorIs(t, err, errJournalDown)
		assert.Equal(t, 3.0, counter(t, reg, "dnsid_journal_failures_total", "op", "read"))
		assert.Equal(t, 1.0, gauge(t, reg, "dnsid_pending_log_entries"))
		assert.Equal(t, 3600.0, gauge(t, reg, "dnsid_pending_log_entry_oldest_age_seconds"))
	})
	t.Run("list", func(t *testing.T) {
		require.NoError(t, j.Journal.(*registry.MemoryJournal).Complete(ctx, agent.FQDN, 0, 0))
		j.listFails.Store(1)
		_, err := r.ResumePending(ctx)
		require.ErrorIs(t, err, errJournalDown)
		assert.Equal(t, 4.0, counter(t, reg, "dnsid_journal_failures_total", "op", "read"))
		assert.Equal(t, 1.0, gauge(t, reg, "dnsid_pending_log_entries"), "as the last run that read the journal left it")
		assert.Equal(t, 3600.0, gauge(t, reg, "dnsid_pending_log_entry_oldest_age_seconds"))
		n, err := testutil.GatherAndCount(reg, "dnsid_log_entry_attempt_failures_total", "dnsid_journal_failures_total", "dnsid_pending_log_entries", "dnsid_pending_log_entry_oldest_age_seconds")
		require.NoError(t, err)
		assert.Equal(t, 5, n, "two counter series and two gauges, plus a read series")
	})
}

// registerMetrics registers r's collectors on a fresh Prometheus registry.
func registerMetrics(t *testing.T, r *registry.Registry) *prometheus.Registry {
	t.Helper()
	reg := prometheus.NewRegistry()
	for _, c := range r.ProvideMetrics() {
		require.NoError(t, reg.Register(c))
	}
	return reg
}

// counter is the value of the series of name with the one label, 0 when
// the series does not exist yet.
func counter(t *testing.T, reg *prometheus.Registry, name, label, value string) float64 {
	t.Helper()
	families, err := reg.Gather()
	require.NoError(t, err)
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == label && l.GetValue() == value {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// gauge is the value of the gauge of name.
func gauge(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	families, err := reg.Gather()
	require.NoError(t, err)
	for _, f := range families {
		if f.GetName() == name {
			require.Len(t, f.GetMetric(), 1)
			return f.GetMetric()[0].GetGauge().GetValue()
		}
	}
	t.Fatalf("no gauge %s", name)
	return 0
}

// applyTextLogger applies a text logger without times to r and returns
// what it writes.
func applyTextLogger(r *registry.Registry) *syncBuffer {
	var buf syncBuffer
	r.ApplyLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}})))
	return &buf
}

// syncBuffer is a buffer Run writes while the test reads.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestResumeIsBounded: passes never overlap, and a wedged log ends one
// resume at the timeout, in a pass or a request, with the attempt counted;
// acceptance and a revoke's journal write do not wait on the log.
func TestResumeIsBounded(t *testing.T) {
	ctx := context.Background()

	t.Run("one pass at a time", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		r, _, store, entry := recovering(t, l, nil)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, errStillPending)

		l.started, l.release = make(chan struct{}, 1), make(chan struct{})
		done := make(chan error)
		go func() {
			_, err := r.ResumePending(ctx)
			done <- err
		}()
		<-l.started
		left, err := r.ResumePending(ctx)
		assert.ErrorIs(t, err, registry.ErrResumeRunning)
		assert.Nil(t, left, "the second pass started nothing")
		close(l.release)
		require.NoError(t, <-done)
		state, _ := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateActive, state)
		_, err = r.ResumePending(ctx)
		assert.NoError(t, err, "a pass after the first one runs")
	})
	t.Run("a wedged lookup ends at the timeout", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		j := registry.NewMemoryJournal()
		r, _, _, entry := recovering(t, l, j)
		registry.SetResumeTimeout(r, 50*time.Millisecond)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, errStillPending)

		l.wedged = true
		start := time.Now()
		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		require.Len(t, left, 1, "the entry is left for the next pass")
		assert.Equal(t, 2, left[0].Attempts, "the timeout counts as an attempt")
		assert.Contains(t, left[0].LastError, context.DeadlineExceeded.Error())

		_, err = activate(ctx, r, recordFQDN, entry)
		assert.ErrorIs(t, err, errStillPending, "a retry is bounded too")
		assert.Less(t, time.Since(start), 2*time.Second)
	})
	t.Run("an accepted submit retains its row after a timeout", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), wedged: true}
		j := registry.NewMemoryJournal()
		r, _, store, entry := recovering(t, l, j)
		reqCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		_, err := activate(reqCtx, r, recordFQDN, entry)
		assert.ErrorIs(t, err, errStillPending, "acceptance does not wait on the log")
		list, err := j.List(ctx)
		require.NoError(t, err)
		require.Len(t, list, 1, "the accepted entry stays journaled")
		assert.Contains(t, list[0].LastError, context.DeadlineExceeded.Error())
		_, issued := agentState(t, store)
		assert.False(t, issued)
	})
	t.Run("the request's move is not bounded by the resume timeout", func(t *testing.T) {
		s := newRevoking(t, openLog(t), registry.NewMemoryJournal())
		s.activate(t)
		registry.SetResumeTimeout(s.r, 20*time.Millisecond)
		s.provider.removeDelay = 100 * time.Millisecond
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		agent, _ := answered(t, s.r, answer)
		require.NoError(t, err, "a slow withdrawal finishes")
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, 1, s.provider.removes)
	})
	t.Run("a revoke never asks a wedged log its size", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t)}
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		s.activate(t)
		registry.SetResumeTimeout(s.r, 50*time.Millisecond)
		l.wedged = true
		reqCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		answer, err := s.r.Revoke(reqCtx, recordFQDN, "", "keyCompromise")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		assert.True(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		queue := queueOf(t, j)
		require.Len(t, queue, 1)
		assert.Equal(t, uint64(1), queue[0].FromSize, "the lookup starts past the ISSUANCE the registry appended")
	})
}

// TestCheckLog: a log replaced by an empty one after an entry was finished
// is older than the journal, and the check names both numbers; a fresh
// journal and a log that covers the finished entry pass.
func TestCheckLog(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	dir, keyFile, witnessFile, journalFile := filepath.Join(data, "log"), filepath.Join(data, "log.key"), filepath.Join(data, "log-witness.key"), filepath.Join(data, journal.File)
	openFiles := func() (*tessera.Log, *journal.Journal) {
		l, err := tessera.Open(ctx, tessera.Options{Dir: dir, Prefix: issuancePrefix, Scope: "public", LogKeyFile: keyFile, WitnessKeyFile: witnessFile})
		require.NoError(t, err)
		j, err := journal.Open(journalFile)
		require.NoError(t, err)
		return l, j
	}

	l, j := openFiles()
	r, provider, store, entry := recovering(t, l, j)
	require.NoError(t, r.CheckLog(ctx), "a fresh journal passes")
	_, err := activate(ctx, r, recordFQDN, entry)
	require.NoError(t, err)
	require.NoError(t, r.CheckLog(ctx), "the log covers the finished entry")
	require.NoError(t, l.Close(ctx))
	require.NoError(t, j.Close())

	require.NoError(t, os.RemoveAll(dir))
	l, j = openFiles()
	t.Cleanup(func() { _ = l.Close(ctx); _ = j.Close() })
	r = newRegistry(t, store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: provider, TransparencyLog: l, Journal: j})
	err = r.CheckLog(ctx)
	var behind *registry.LogBehindError
	require.ErrorAs(t, err, &behind)
	assert.Equal(t, registry.LogBehindError{Highest: 0, Size: 0}, *behind)
	assert.ErrorContains(t, err, "highest_index=0 log_size=0")
}

// TestRevokeRecovers: a revoke journals its REVOCATION before the move,
// so a move that fails answers its error and keeps the row for a retry or
// the pass; a revoke after the submit's 202 moves at once and queues its
// REVOCATION behind the ISSUANCE, whatever the log does; a REVOCATION
// whose append failed is appended once by the pass or a replay; and DNS
// follows the store, a refused withdrawal keeping the rows until it takes.
func TestRevokeRecovers(t *testing.T) {
	ctx := context.Background()
	moveFails := func(t *testing.T) (*faultyStore, *revoking, registry.TransparencyLog, registry.Journal) {
		t.Helper()
		store, l, j := newFaultyStore(t), openLog(t), registry.NewMemoryJournal()
		s := newRevokingOn(t, store, l, j)
		s.activate(t)
		store.fails.Store(1)
		_, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		require.ErrorIs(t, err, errStoreDown)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRevocation}, queueTypes(t, j), "the row stays")
		assertLogSize(t, l, 2)
		assert.Equal(t, uint64(1), s.agent(t).Head.Sequence, "the log leads the store")
		assert.Len(t, s.provider.Lookup("_dnsid."+recordFQDN), 1, "DNS follows the store, which is ACTIVE")
		assert.Equal(t, 0, s.provider.removes)
		return store, s, l, j
	}
	t.Run("cancel", func(t *testing.T) {
		s := newRevoking(t, openLog(t), registry.NewMemoryJournal())
		answer, err := s.r.Cancel(ctx, recordFQDN, "")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, 0, s.provider.publishes+s.provider.removes, "a cancel makes no provider call")
	})
	t.Run("the move fails", func(t *testing.T) {
		_, s, l, j := moveFails(t)
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		agent := s.agent(t)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, "keyCompromise", agent.RevocationReason, "the entry's reason")
		assert.Equal(t, 1, s.provider.removes, "the records were withdrawn")
		assert.Empty(t, s.provider.Lookup("_dnsid."+recordFQDN))
		found := entriesOf(t, l, dnsidlog.LogEventRevocation)
		require.Len(t, found, 1)
		event, err := found[0].Event()
		require.NoError(t, err)
		assert.True(t, event.Timestamp.Equal(agent.LastTransitionAt), "moved at the entry's time")
		assert.Empty(t, queueOf(t, j))
	})
	t.Run("the move fails, then the revoke again", func(t *testing.T) {
		_, s, l, j := moveFails(t)
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, uint64(1), agent.Head.Sequence)
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1)
		assert.Empty(t, queueOf(t, j))
	})
	t.Run("the withdrawal fails twice", func(t *testing.T) {
		l, j := openLog(t), registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		s.activate(t)
		s.provider.refuse = errors.New("provider down")
		for range 2 {
			answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
			agent, pending := answered(t, s.r, answer)
			require.NoError(t, err)
			assert.True(t, pending)
			assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		}
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRevocation}, queueTypes(t, j), "the row stays")
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1, "the log walk went on")
		assert.Len(t, s.provider.Lookup("_dnsid."+recordFQDN), 1, "the records are still published")
		assert.Contains(t, queueOf(t, j)[0].LastError, "provider down", "the failure is on the row")

		s.provider.refuse = nil
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Equal(t, 1, s.provider.removes)
		assert.Empty(t, s.provider.Lookup("_dnsid."+recordFQDN))
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1, "not appended again")
	})
	t.Run("the move takes and the finish fails", func(t *testing.T) {
		store := newFaultyStore(t)
		l, j := openLog(t), registry.NewMemoryJournal()
		s := newRevokingOn(t, store, l, j)
		s.activate(t)
		store.passes.Store(1)
		store.fails.Store(1)
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		require.NotNil(t, agent, "the agent as moved")
		assert.True(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, uint64(0), agent.Head.Sequence, "the head is not advanced")
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRevocation}, queueTypes(t, j), "the row stays")

		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Equal(t, uint64(1), s.agent(t).Head.Sequence)
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1, "not appended again")
	})
	t.Run("revoke after the 202 with the withdrawal refused", func(t *testing.T) {
		l, j := openLog(t), registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		result, err := s.r.Submit(ctx, recordFQDN, s.entry)
		require.NoError(t, err)
		require.Equal(t, registry.SubmissionQueued, result.State)
		s.provider.refuse = errors.New("provider down")
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		assert.True(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		logged, err := l.Find(ctx, recordFQDN, 0, 0)
		require.NoError(t, err)
		require.Len(t, logged, 2, "both entries reach the log")
		assert.Equal(t, s.entry, logged[0].Entry, "the ISSUANCE first")
		agent = s.agent(t)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State, "the ISSUANCE does not activate an agent with a REVOCATION behind it")
		assert.Equal(t, uint64(1), agent.Head.Sequence)
		assert.Equal(t, 0, s.provider.publishes, "the store was REVOKED before any sync")
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance, dnsidlog.LogEventRevocation}, queueTypes(t, j), "a failed sync keeps every row")

		s.provider.refuse = nil
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Equal(t, dnsidlog.AgentStateRevoked, s.agent(t).State)
		assert.Equal(t, 1, s.provider.removes)
		assert.Equal(t, []registry.EventType{registry.EventCreated, registry.EventRevoked}, s.sink.types(), "never ACTIVE")
	})
	// afterSubmit revokes an agent whose ISSUANCE is journaled and not in
	// the log, over a log that fails until the test lets it.
	afterSubmit := func(t *testing.T, l *faultyLog) (*revoking, registry.Journal) {
		t.Helper()
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		broken := l.broken
		l.broken = nil
		result, err := s.r.Submit(ctx, recordFQDN, s.entry)
		require.NoError(t, err)
		require.Equal(t, registry.SubmissionQueued, result.State)
		l.broken = broken
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err, "a revoke never waits on the log")
		assert.True(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Nil(t, agent.Head, "the ISSUANCE is not finished")
		assert.Equal(t, 1, s.provider.removes, "the records were withdrawn")
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance, dnsidlog.LogEventRevocation}, queueTypes(t, j))
		return s, j
	}
	// bothLand checks the log holds the ISSUANCE and then the REVOCATION
	// chained to its ACTIVE state, and the agent was never ACTIVE.
	bothLand := func(t *testing.T, s *revoking, l registry.TransparencyLog, j registry.Journal) {
		t.Helper()
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Empty(t, queueOf(t, j))
		logged, err := l.Find(ctx, recordFQDN, 0, 0)
		require.NoError(t, err)
		require.Len(t, logged, 2)
		assert.Equal(t, s.entry, logged[0].Entry, "the ISSUANCE first")
		issued, err := registry.IssuanceHead(recordFQDN, logged[0])
		require.NoError(t, err)
		found := entriesOf(t, l, dnsidlog.LogEventRevocation)
		require.Len(t, found, 1)
		var chain struct {
			Seq  uint64 `json:"seq"`
			Prev string `json:"prev_event_id"`
			Hash string `json:"prev_state_hash"`
		}
		raw, err := found[0].Bytes()
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &chain))
		assert.Equal(t, registry.ChainHead{Sequence: 1, EventID: issued.EventID, StateHash: issued.StateHash}, registry.ChainHead{Sequence: chain.Seq, EventID: chain.Prev, StateHash: chain.Hash}, "chained to the ISSUANCE's ACTIVE state")
		agent := s.agent(t)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		require.NotNil(t, agent.Head)
		assert.Equal(t, found[0].EventID(), agent.Head.EventID)
		assert.Equal(t, uint64(1), agent.Head.Sequence)
		assert.Equal(t, uint64(1), agent.Head.Index)
		assert.Equal(t, []registry.EventType{registry.EventCreated, registry.EventRevoked}, s.sink.types(), "never ACTIVE")
	}
	t.Run("revoke after the 202", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		s, j := afterSubmit(t, l)
		bothLand(t, s, l, j)
	})
	t.Run("revoke after the 202, log down", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), broken: assert.AnError}
		s, j := afterSubmit(t, l)
		_, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateRevoked, s.agent(t).State, "REVOKED while the log is down")
		assert.Len(t, queueOf(t, j), 2)
		l.broken = nil
		bothLand(t, s, l, j)
	})
	t.Run("revoke again while both are pending", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), broken: assert.AnError}
		s, j := afterSubmit(t, l)
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		assert.True(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Len(t, queueOf(t, j), 2, "nothing new is queued")
		_, err = s.r.Revoke(ctx, recordFQDN, "", "cessationOfOperation")
		assert.ErrorIs(t, err, registry.ErrRevokedForAnotherReason)
	})
	t.Run("crash between the ISSUANCE's finish and its complete", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t)}
		j := &faultyJournal{Journal: registry.NewMemoryJournal()}
		s := newRevoking(t, l, j)
		_, err := s.r.Submit(ctx, recordFQDN, s.entry)
		require.NoError(t, err)
		j.completeFails.Store(2)
		pending, err := registry.ResumeNext(ctx, s.r)
		require.NoError(t, err)
		assert.True(t, pending)
		require.NotNil(t, s.agent(t).Head, "the head is the ISSUANCE")
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance}, queueTypes(t, j), "its row is still queued")

		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		_, pending = answered(t, s.r, answer)
		require.NoError(t, err)
		assert.True(t, pending)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance, dnsidlog.LogEventRevocation}, queueTypes(t, j))

		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Equal(t, int32(2), l.appends.Load(), "the ISSUANCE is completed, not appended again")
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1)
		assert.Equal(t, uint64(1), s.agent(t).Head.Sequence)
	})
	t.Run("cancel after the 202", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t)}
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		_, err := s.r.Submit(ctx, recordFQDN, s.entry)
		require.NoError(t, err)
		_, err = s.r.Cancel(ctx, recordFQDN, "")
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.ErrorIs(t, err, registry.ErrIssuanceInProgress)
		assert.Equal(t, int32(0), l.appends.Load())
		assert.Equal(t, dnsidlog.AgentStateProvisioning, s.agent(t).State)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance}, queueTypes(t, j))
	})
	// pendingRevocation revokes an ACTIVE agent whose REVOCATION append
	// fails, before or after it lands.
	pendingRevocation := func(t *testing.T, landed bool) (*faultyLog, *revoking, registry.Journal) {
		t.Helper()
		l := &faultyLog{Log: openLog(t)}
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		s.activate(t)
		if landed {
			l.afterErr = assert.AnError
		} else {
			l.appendErr = assert.AnError
		}
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err, "the revoke stands")
		assert.True(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, 1, s.provider.removes, "the records were withdrawn")
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRevocation}, queueTypes(t, j))
		return l, s, j
	}
	for _, landed := range []bool{false, true} {
		name := map[bool]string{false: "REVOCATION append fails", true: "REVOCATION lands and reports an error"}[landed]
		t.Run(name, func(t *testing.T) {
			l, s, _ := pendingRevocation(t, landed)
			left, err := s.r.ResumePending(ctx)
			require.NoError(t, err)
			assert.Empty(t, left)
			assertLogSize(t, l, 2)
			assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1)
			head := s.agent(t).Head
			require.NotNil(t, head)
			assert.Equal(t, uint64(1), head.Sequence)
			assert.Equal(t, uint64(1), head.Index)
			assert.Len(t, s.sink.types(), 3, "the finish emits nothing")
		})
	}
	t.Run("cancel while the REVOCATION is pending", func(t *testing.T) {
		_, s, j := pendingRevocation(t, false)
		_, err := s.r.Cancel(ctx, recordFQDN, "")
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.NotErrorIs(t, err, registry.ErrIssuanceInProgress, "the ISSUANCE is in the log")
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRevocation}, queueTypes(t, j))
	})
	t.Run("replay while the REVOCATION is pending", func(t *testing.T) {
		l, s, j := pendingRevocation(t, false)
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		_, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		assert.False(t, pending, "the replay appended it")
		assert.Empty(t, queueOf(t, j))
		assertLogSize(t, l, 2)
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1)
	})
}

// TestResumeRevocationOnStart: a REVOCATION row left by a failed append
// is appended by the pass of a server reopened over the same files.
func TestResumeRevocationOnStart(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	dir, keyFile, witnessFile, journalFile := filepath.Join(data, "log"), filepath.Join(data, "log.key"), filepath.Join(data, "log-witness.key"), filepath.Join(data, journal.File)
	openFiles := func() (*tessera.Log, *journal.Journal) {
		l, err := tessera.Open(ctx, tessera.Options{Dir: dir, Prefix: issuancePrefix, Scope: "public", LogKeyFile: keyFile, WitnessKeyFile: witnessFile})
		require.NoError(t, err)
		j, err := journal.Open(journalFile)
		require.NoError(t, err)
		return l, j
	}
	first, firstJournal := openFiles()
	faulty := &faultyLog{Log: first}
	s := newRevoking(t, faulty, firstJournal)
	s.activate(t)
	faulty.appendErr = assert.AnError
	answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
	_, pending := answered(t, s.r, answer)
	require.NoError(t, err)
	require.True(t, pending)
	require.NoError(t, first.Close(ctx))
	require.NoError(t, firstJournal.Close())

	l, j := openFiles()
	t.Cleanup(func() { _ = l.Close(ctx); _ = j.Close() })
	r := newRegistry(t, s.store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: s.provider, TransparencyLog: l, Journal: j})
	left, err := r.ResumePending(ctx)
	require.NoError(t, err)
	assert.Empty(t, left)
	assertLogSize(t, l, 2)
	assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1)
	assert.Equal(t, uint64(1), s.agent(t).Head.Index)
}

// TestClosingEntryKeptAcrossEnds: a retire or revoke that meets a pending
// REVOCATION or RETIREMENT is refused without touching the log, and the
// row stays for the pass, which appends it once.
func TestClosingEntryKeptAcrossEnds(t *testing.T) {
	ctx := context.Background()
	for typ, end := range map[dnsidlog.LogEventType]func(*registry.Registry) error{
		dnsidlog.LogEventRevocation: func(r *registry.Registry) error { _, err := r.Retire(ctx, recordFQDN, ""); return err },
		dnsidlog.LogEventRetirement: func(r *registry.Registry) error {
			_, err := r.Revoke(ctx, recordFQDN, "", "keyCompromise")
			return err
		},
	} {
		t.Run(string(typ), func(t *testing.T) {
			l := &faultyLog{Log: openLog(t)}
			j := registry.NewMemoryJournal()
			s := newRevoking(t, l, j)
			s.activate(t)
			l.lookupErr = assert.AnError
			var pending bool
			var answer *registry.AgentStatus
			var err error
			if typ == dnsidlog.LogEventRevocation {
				answer, err = s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
				_, pending = answered(t, s.r, answer)
			} else {
				answer, err = s.r.Retire(ctx, recordFQDN, "")
				_, pending = answered(t, s.r, answer)
			}
			require.NoError(t, err)
			require.True(t, pending)

			appends, finds := l.appends.Load(), l.finds.Load()
			var refused *registry.TransitionError
			require.ErrorAs(t, end(s.r), &refused)
			assert.Equal(t, []dnsidlog.LogEventType{typ}, queueTypes(t, j), "the row stays")
			assert.Equal(t, appends, l.appends.Load(), "no append")
			assert.Equal(t, finds, l.finds.Load(), "no lookup")

			l.lookupErr = nil
			left, err := s.r.ResumePending(ctx)
			require.NoError(t, err)
			assert.Empty(t, left)
			assert.Len(t, entriesOf(t, l, typ), 1, "appended, not dropped")
			assert.Equal(t, uint64(1), s.agent(t).Head.Sequence)
		})
	}
}

// TestRetireRecovers: a retire whose move fails answers its error and
// keeps the row for a retry or the pass, a RETIREMENT whose append failed
// is appended once by the pass, and a refused withdrawal keeps the row
// until it takes.
func TestRetireRecovers(t *testing.T) {
	ctx := context.Background()
	moveFails := func(t *testing.T) (*revoking, registry.TransparencyLog, registry.Journal) {
		t.Helper()
		store, l, j := newFaultyStore(t), openLog(t), registry.NewMemoryJournal()
		s := newRevokingOn(t, store, l, j)
		s.activate(t)
		store.fails.Store(1)
		_, err := s.r.Retire(ctx, recordFQDN, "")
		require.ErrorIs(t, err, errStoreDown)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRetirement}, queueTypes(t, j), "the row stays")
		return s, l, j
	}
	t.Run("the withdrawal fails twice", func(t *testing.T) {
		l, j := openLog(t), registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		s.activate(t)
		s.provider.refuse = errors.New("provider down")
		for range 2 {
			answer, err := s.r.Retire(ctx, recordFQDN, "")
			agent, pending := answered(t, s.r, answer)
			require.NoError(t, err)
			assert.True(t, pending)
			assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
		}
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRetirement}, queueTypes(t, j), "the row stays")
		assert.Len(t, s.provider.Lookup("_dnsid."+recordFQDN), 1, "the records are still published")

		s.provider.refuse = nil
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Equal(t, 1, s.provider.removes)
		assert.Empty(t, s.provider.Lookup("_dnsid."+recordFQDN))
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRetirement), 1, "appended once")
	})
	t.Run("the move fails", func(t *testing.T) {
		s, l, j := moveFails(t)
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Equal(t, dnsidlog.AgentStateRetired, s.agent(t).State)
		assert.Equal(t, 1, s.provider.removes, "the records were withdrawn")
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRetirement), 1)
		assert.Empty(t, queueOf(t, j))
	})
	t.Run("the move fails, then the retire again", func(t *testing.T) {
		s, l, j := moveFails(t)
		answer, err := s.r.Retire(ctx, recordFQDN, "")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRetirement), 1)
		assert.Empty(t, queueOf(t, j))
	})
	// pendingRetirement retires an ACTIVE agent whose RETIREMENT append
	// fails, before or after it lands.
	pendingRetirement := func(t *testing.T, landed bool) (*faultyLog, *revoking, registry.Journal) {
		t.Helper()
		l := &faultyLog{Log: openLog(t)}
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		s.activate(t)
		if landed {
			l.afterErr = assert.AnError
		} else {
			l.appendErr = assert.AnError
		}
		answer, err := s.r.Retire(ctx, recordFQDN, "")
		agent, pending := answered(t, s.r, answer)
		require.NoError(t, err, "the retire stands")
		assert.True(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
		assert.Equal(t, 1, s.provider.removes, "the records were withdrawn")
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRetirement}, queueTypes(t, j))
		return l, s, j
	}
	for _, landed := range []bool{false, true} {
		name := map[bool]string{false: "RETIREMENT append fails", true: "RETIREMENT lands and reports an error"}[landed]
		t.Run(name, func(t *testing.T) {
			l, s, _ := pendingRetirement(t, landed)
			left, err := s.r.ResumePending(ctx)
			require.NoError(t, err)
			assert.Empty(t, left)
			assertLogSize(t, l, 2)
			assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRetirement), 1)
			head := s.agent(t).Head
			require.NotNil(t, head)
			assert.Equal(t, uint64(1), head.Sequence)
			assert.Equal(t, uint64(1), head.Index)
			assert.Len(t, s.sink.types(), 3, "the finish emits nothing")
		})
	}
	t.Run("pending ISSUANCE", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		_, err := activate(ctx, s.r, recordFQDN, s.entry)
		require.ErrorIs(t, err, errStillPending)
		_, err = s.r.Retire(ctx, recordFQDN, "")
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, refused.From)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance}, queueTypes(t, j), "the row stays")
		_, err = activate(ctx, s.r, recordFQDN, s.entry)
		require.NoError(t, err, "the activation still finishes")
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assertLogSize(t, l, 1)
	})
	t.Run("replay while the RETIREMENT is pending", func(t *testing.T) {
		l, s, j := pendingRetirement(t, false)
		answer, err := s.r.Retire(ctx, recordFQDN, "")
		_, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		assert.False(t, pending, "the replay appended it")
		assert.Empty(t, queueOf(t, j))
		assertLogSize(t, l, 2)
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRetirement), 1)
	})
}

// TestResumeRetirementOnStart: a RETIREMENT row left by a failed append
// is appended by the pass of a server reopened over the same files.
func TestResumeRetirementOnStart(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	dir, keyFile, witnessFile, journalFile := filepath.Join(data, "log"), filepath.Join(data, "log.key"), filepath.Join(data, "log-witness.key"), filepath.Join(data, journal.File)
	openFiles := func() (*tessera.Log, *journal.Journal) {
		l, err := tessera.Open(ctx, tessera.Options{Dir: dir, Prefix: issuancePrefix, Scope: "public", LogKeyFile: keyFile, WitnessKeyFile: witnessFile})
		require.NoError(t, err)
		j, err := journal.Open(journalFile)
		require.NoError(t, err)
		return l, j
	}
	first, firstJournal := openFiles()
	faulty := &faultyLog{Log: first}
	s := newRevoking(t, faulty, firstJournal)
	s.activate(t)
	faulty.appendErr = assert.AnError
	answer, err := s.r.Retire(ctx, recordFQDN, "")
	_, pending := answered(t, s.r, answer)
	require.NoError(t, err)
	require.True(t, pending)
	require.NoError(t, first.Close(ctx))
	require.NoError(t, firstJournal.Close())

	l, j := openFiles()
	t.Cleanup(func() { _ = l.Close(ctx); _ = j.Close() })
	r := newRegistry(t, s.store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: s.provider, TransparencyLog: l, Journal: j})
	left, err := r.ResumePending(ctx)
	require.NoError(t, err)
	assert.Empty(t, left)
	assertLogSize(t, l, 2)
	assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRetirement), 1)
	assert.Equal(t, uint64(1), s.agent(t).Head.Index)
	assert.Equal(t, dnsidlog.AgentStateRetired, s.agent(t).State)
}

// loggedTypes is the types of the agent's entries in the log, in order.
func loggedTypes(t *testing.T, l registry.TransparencyLog) []dnsidlog.LogEventType {
	t.Helper()
	logged, err := l.Find(context.Background(), recordFQDN, 0, 0)
	require.NoError(t, err)
	var types []dnsidlog.LogEventType
	for _, e := range logged {
		var typed struct {
			Type dnsidlog.LogEventType `json:"type"`
		}
		require.NoError(t, json.Unmarshal(e.Entry, &typed))
		types = append(types, typed.Type)
	}
	return types
}

// TestRotationRecovers: a KEY_ROTATION takes the journal's paths as any
// entry does. A pass finishes one whose append or complete failed without
// appending it twice, and a REVOCATION queued behind one finishes after it.
func TestRotationRecovers(t *testing.T) {
	ctx := context.Background()
	rotating := func(t *testing.T, j registry.Journal) (*revoking, *faultyLog, []byte) {
		t.Helper()
		l := &faultyLog{Log: openLog(t)}
		s := newRevoking(t, l, j)
		s.activate(t)
		return s, l, preparedRotation(t, s)
	}
	submitted := func(t *testing.T, s *revoking, entry []byte) {
		t.Helper()
		result, err := s.r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		require.Equal(t, registry.SubmissionQueued, result.State)
	}
	assertRotated := func(t *testing.T, s *revoking) {
		t.Helper()
		agent := s.agent(t)
		assert.Equal(t, testkeys.Public(t, "ed25519-c"), agent.OperationalKey.Public())
		require.NotNil(t, agent.Head)
		assert.Equal(t, dnsidlog.LogEventKeyRotation, agent.Head.Type)
		assert.Equal(t, uint64(1), agent.Head.Sequence)
		assert.Equal(t, uint64(1), agent.Head.Index)
	}
	t.Run("the append lands and reports an error", func(t *testing.T) {
		j := registry.NewMemoryJournal()
		s, l, entry := rotating(t, j)
		l.afterErr = assert.AnError
		submitted(t, s, entry)

		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Len(t, left, 1)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventKeyRotation}, queueTypes(t, j), "the row stays")
		agent := s.agent(t)
		assert.Equal(t, testkeys.Public(t, "ed25519-a"), agent.OperationalKey.Public(), "the old key")
		assert.Equal(t, dnsidlog.LogEventIssuance, agent.Head.Type)

		left, err = s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Empty(t, queueOf(t, j))
		assertRotated(t, s)
		assert.Equal(t, int32(2), l.appends.Load(), "the ISSUANCE and the rotation, once each")
		assertLogSize(t, l, 2)
	})
	t.Run("the finish lands and the complete fails", func(t *testing.T) {
		j := &faultyJournal{Journal: registry.NewMemoryJournal()}
		s, l, entry := rotating(t, j)
		j.completeFails.Store(1)
		submitted(t, s, entry)

		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Len(t, left, 1)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventKeyRotation}, queueTypes(t, j), "the row stays")
		assertRotated(t, s)
		again, err := s.r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, registry.SubmissionQueued, again.State, "the queue is read before the head")

		left, err = s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Empty(t, queueOf(t, j))
		assertRotated(t, s)
		assert.Equal(t, int32(2), l.appends.Load(), "no append for the finished row")
		assertLogSize(t, l, 2)
	})
	t.Run("a REVOCATION queued behind it", func(t *testing.T) {
		j := registry.NewMemoryJournal()
		s, l, entry := rotating(t, j)
		l.broken = errors.New("the log is down")
		submitted(t, s, entry)
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		_, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		assert.True(t, pending)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventKeyRotation, dnsidlog.LogEventRevocation}, queueTypes(t, j))
		agent := s.agent(t)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, testkeys.Public(t, "ed25519-a"), agent.OperationalKey.Public(), "the old key until the rotation is in the log")

		l.broken = nil
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Empty(t, queueOf(t, j))
		agent = s.agent(t)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, testkeys.Public(t, "ed25519-c"), agent.OperationalKey.Public())
		require.NotNil(t, agent.Head)
		assert.Equal(t, dnsidlog.LogEventRevocation, agent.Head.Type)
		assert.Equal(t, uint64(2), agent.Head.Sequence)
		assert.Equal(t, uint64(2), agent.Head.Index)
		entity := dnsidcrypto.Thumbprint(s.r.EntityKey().Public())
		assert.Equal(t, dnsidcrypto.StateHash(recordFQDN, string(dnsidlog.AgentStateRevoked), entity, testkeys.Thumbprint(t, "ed25519-c")), agent.Head.StateHash, "REVOKED over the new key")
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventIssuance, dnsidlog.LogEventKeyRotation, dnsidlog.LogEventRevocation}, loggedTypes(t, l))

		result, err := s.r.Submit(ctx, recordFQDN, entry)
		assert.Nil(t, result)
		var refused *registry.TransitionError
		assert.ErrorAs(t, err, &refused, "the stream has moved past the rotation")
	})
	t.Run("a REVOCATION queued behind it as the head", func(t *testing.T) {
		j := registry.NewMemoryJournal()
		s, l, entry := rotating(t, j)
		submitted(t, s, entry)
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		require.Empty(t, left)
		l.broken = errors.New("the log is down")
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		_, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		require.True(t, pending)
		assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRevocation}, queueTypes(t, j))

		result, err := s.r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, registry.SubmissionLogged, result.State, "the head answers before the queue behind it")
		assert.Equal(t, uint64(1), result.Index)
	})
}

// TestResumeKeyRotationOnStart: a KEY_ROTATION row whose append landed
// unanswered is finished by the pass of a server reopened over the same
// files.
func TestResumeKeyRotationOnStart(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	dir, keyFile, witnessFile, journalFile := filepath.Join(data, "log"), filepath.Join(data, "log.key"), filepath.Join(data, "log-witness.key"), filepath.Join(data, journal.File)
	openFiles := func() (*tessera.Log, *journal.Journal) {
		l, err := tessera.Open(ctx, tessera.Options{Dir: dir, Prefix: issuancePrefix, Scope: "public", LogKeyFile: keyFile, WitnessKeyFile: witnessFile})
		require.NoError(t, err)
		j, err := journal.Open(journalFile)
		require.NoError(t, err)
		return l, j
	}
	first, firstJournal := openFiles()
	faulty := &faultyLog{Log: first}
	s := newRevoking(t, faulty, firstJournal)
	s.activate(t)
	entry := preparedRotation(t, s)
	faulty.afterErr = assert.AnError
	result, err := s.r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	require.Equal(t, registry.SubmissionQueued, result.State)
	left, err := s.r.ResumePending(ctx)
	require.NoError(t, err)
	require.Len(t, left, 1, "the append landed and reported an error")
	require.NoError(t, first.Close(ctx))
	require.NoError(t, firstJournal.Close())

	l, j := openFiles()
	t.Cleanup(func() { _ = l.Close(ctx); _ = j.Close() })
	r := newRegistry(t, s.store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: s.provider, TransparencyLog: l, Journal: j})
	left, err = r.ResumePending(ctx)
	require.NoError(t, err)
	assert.Empty(t, left)
	assertLogSize(t, l, 2)
	agent := s.agent(t)
	require.NotNil(t, agent.Head)
	assert.Equal(t, dnsidlog.LogEventKeyRotation, agent.Head.Type)
	assert.Equal(t, uint64(1), agent.Head.Index)
	assert.Equal(t, testkeys.Public(t, "ed25519-c"), agent.OperationalKey.Public())
}

// hangingJournal is a journal whose first List signals started and waits
// for release.
type hangingJournal struct {
	registry.Journal
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (j *hangingJournal) List(ctx context.Context) ([]*registry.PendingEntry, error) {
	j.once.Do(func() {
		close(j.started)
		<-j.release
	})
	return j.Journal.List(ctx)
}

// TestResumePendingLastRunGauge: the last-run gauge reads the registry's start
// until a run ends, then the end of each run, failed or not.
func TestResumePendingLastRunGauge(t *testing.T) {
	ctx := context.Background()
	now := t0
	j := &faultyJournal{Journal: registry.NewMemoryJournal()}
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", DNSProvider: dnsmemory.New("agents.example.test"), Journal: j, Now: func() time.Time { return now }})
	reg := registerMetrics(t, r)
	const name = "dnsid_resume_pending_last_run_timestamp_seconds"
	assert.Equal(t, float64(t0.Unix()), gauge(t, reg, name), "the start, before any run")

	now = now.Add(time.Minute)
	_, err := r.ResumePending(ctx)
	require.NoError(t, err)
	assert.Equal(t, float64(now.Unix()), gauge(t, reg, name))

	now = now.Add(time.Minute)
	j.listFails.Store(1)
	_, err = r.ResumePending(ctx)
	require.ErrorIs(t, err, errJournalDown)
	assert.Equal(t, float64(now.Unix()), gauge(t, reg, name), "a failed run ends too")
}

// TestRunWarnsHungRun: while a run hangs, each tick it keeps out writes
// one warning with how long the run has taken, a submit's entry is still
// appended, and the last-run gauge stays where it was until the run ends.
func TestRunWarnsHungRun(t *testing.T) {
	ctx := context.Background()
	var clock atomic.Int64
	clock.Store(t0.UnixNano())
	j := &hangingJournal{Journal: registry.NewMemoryJournal(), started: make(chan struct{}), release: make(chan struct{})}
	l := openLog(t)
	r, _, store, entry := recoveringWith(t, memoryStore(t), l, j, func() time.Time { return time.Unix(0, clock.Load()).UTC() })
	reg := registerMetrics(t, r)
	logs := applyTextLogger(r)
	const name = "dnsid_resume_pending_last_run_timestamp_seconds"

	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(runCtx, 10*time.Millisecond)
	}()
	<-j.started
	clock.Store(t0.Add(5 * time.Minute).UnixNano())
	want := `level=WARN msg="the resume pending process is still running" running_for=5m0s` + "\n"
	assert.Eventually(t, func() bool { return strings.Contains(logs.String(), want) }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, float64(t0.Unix()), gauge(t, reg, name), "no run has ended")

	result, err := r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	require.Equal(t, registry.SubmissionQueued, result.State)
	assert.Eventually(t, func() bool {
		state, _ := agentState(t, store)
		return state == dnsidlog.AgentStateActive
	}, 5*time.Second, 10*time.Millisecond, "the append does not wait for the hung run")
	assertLogSize(t, l, 1)

	close(j.release)
	assert.Eventually(t, func() bool { return gauge(t, reg, name) == float64(t0.Add(5*time.Minute).Unix()) }, 5*time.Second, 10*time.Millisecond)
	stop()
	<-done
}

// TestRunWarnsNothingAfterTheRun: a tick that finds the run already ended
// writes no line.
func TestRunWarnsNothingAfterTheRun(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", DNSProvider: dnsmemory.New("agents.example.test")})
	logs := applyTextLogger(r)
	_, err := r.ResumePending(context.Background())
	require.NoError(t, err)
	registry.WarnRunning(r)
	assert.Empty(t, logs.String())
}

// TestRevokeAnswerWithoutTheQueue: a revoke whose last journal read fails
// still answers the revoked agent, with DNS pending, since the provider
// refused the withdrawal.
func TestRevokeAnswerWithoutTheQueue(t *testing.T) {
	ctx := context.Background()
	j := &faultyJournal{Journal: registry.NewMemoryJournal()}
	r, provider, _, entry := recovering(t, openLog(t), j)
	_, err := r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	pending, err := registry.ResumeAcknowledged(ctx, r, recordFQDN)
	require.NoError(t, err)
	require.False(t, pending)
	provider.refuse = errors.New("the provider is down")
	j.pendingPasses.Store(2)
	j.pendingFails.Store(1)
	status, err := r.Revoke(ctx, recordFQDN, "", "keyCompromise")
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateRevoked, status.Agent.State)
	require.NotNil(t, status.Head)
	assert.Equal(t, dnsidlog.LogEventRevocation, status.Head.Type, "the REVOCATION is logged")
	assert.Equal(t, registry.DNSPending, status.DNS, "the records may still be up")
	assert.Zero(t, j.pendingFails.Load(), "the last read failed")
}
