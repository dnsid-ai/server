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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// ErrLogUnavailable reports a log that did not answer during readback of
// an accepted ISSUANCE; the caller retries the same bytes.
var ErrLogUnavailable = errors.New("registry: the transparency log did not answer")

// ErrEntryBusy reports a write for an agent whose log entry another call
// is appending or resuming right now. The caller retries with the same
// bytes.
var ErrEntryBusy = errors.New("registry: a log entry for the agent is being submitted")

// ErrResumeRunning is ResumePending's answer when the previous run has
// not finished: it starts no second one.
var ErrResumeRunning = errors.New("registry: the resume pending process is already running")

// ResumeTimeout bounds one resume, the wait for a covering checkpoint
// included, so a wedged log holds neither a background append nor the
// resume pending process.
const ResumeTimeout = 5 * time.Second

// errContradicted reports a pending entry the store contradicts: the agent
// is gone, its head is on another chain, or the entry's move is one the
// transition table refuses. The row stays and is warned about.
var errContradicted = errors.New("registry: the store contradicts the pending log entry")

// claim adds fqdn to the running set and reports whether it was absent.
// A caller that gets true calls release when its write is done.
func (r *Registry) claim(fqdn string) bool {
	_, ok := r.tryClaim(fqdn)
	return ok
}

// tryClaim is claim that also returns, when fqdn is held, the channel its
// release closes.
func (r *Registry) tryClaim(fqdn string) (<-chan struct{}, bool) {
	r.runningMu.Lock()
	defer r.runningMu.Unlock()
	if held, ok := r.running[fqdn]; ok {
		return held, false
	}
	r.running[fqdn] = make(chan struct{})
	return nil, true
}

// claimWait claims fqdn, waiting for the call that holds it to release
// it; each holder's log work is bounded by the resume timeout. It returns
// ErrEntryBusy wrapping ctx's error when ctx ends first.
func (r *Registry) claimWait(ctx context.Context, fqdn string) error {
	for {
		held, ok := r.tryClaim(fqdn)
		if ok {
			return nil
		}
		select {
		case <-held:
		case <-ctx.Done():
			return fmt.Errorf("%w: %s: %w", ErrEntryBusy, fqdn, ctx.Err())
		}
	}
}

func (r *Registry) release(fqdn string) {
	r.runningMu.Lock()
	defer r.runningMu.Unlock()
	close(r.running[fqdn])
	delete(r.running, fqdn)
}

// journalEntry puts entry in the agent's queue at seq. from is where the
// entry's lookup starts in the log. The caller holds fqdn in the running set.
func (r *Registry) journalEntry(ctx context.Context, fqdn string, seq uint64, typ dnsidlog.LogEventType, entry []byte, from uint64) error {
	err := r.journal.Put(ctx, &PendingEntry{FQDN: fqdn, Sequence: seq, Type: typ, Entry: bytes.Clone(entry), FromSize: from, MarkedAt: r.now()})
	if err != nil {
		return fmt.Errorf("registry: journaling the %s entry of %s: %w", typ, fqdn, err)
	}
	return nil
}

// entryEvent parses an entry as the registry built it.
func entryEvent(entry []byte) (dnsidlog.LogEvent, error) {
	var named struct {
		LR string `json:"lr"`
	}
	if err := json.Unmarshal(entry, &named); err != nil {
		return dnsidlog.LogEvent{}, fmt.Errorf("registry: the entry is not JSON: %w", err)
	}
	client, err := c2sptlog.New(named.LR)
	if err != nil {
		return dnsidlog.LogEvent{}, fmt.Errorf("registry: the entry's lr: %w", err)
	}
	prepared, err := client.ParsePreparedEvent(entry)
	if err != nil {
		return dnsidlog.LogEvent{}, fmt.Errorf("registry: the entry does not parse: %w", err)
	}
	event, err := prepared.Event()
	if err != nil {
		return dnsidlog.LogEvent{}, fmt.Errorf("registry: the entry's event: %w", err)
	}
	return event, nil
}

// terminalMove is the store move a terminal entry makes once it is queued,
// at the entry's own reason and time: a REVOCATION's revoke and a
// RETIREMENT's retire. Any other entry moves nothing until its finish.
func terminalMove(e *PendingEntry) (func(*Agent) error, error) {
	state, ok := impliedStates[e.Type]
	if !ok {
		return nil, fmt.Errorf("registry: no finish for a %s entry", e.Type)
	}
	if !terminal(e.Type) {
		return nil, nil
	}
	event, err := entryEvent(e.Entry)
	if err != nil {
		return nil, err
	}
	if e.Type == dnsidlog.LogEventRevocation {
		return func(a *Agent) error { return a.Revoke(event.Reason, event.Timestamp) }, nil
	}
	return func(a *Agent) error { return a.Transition(state, event.Timestamp) }, nil
}

// contradicted wraps a move the transition table refuses as errContradicted.
func contradicted(agent *Agent, e *PendingEntry, err error) error {
	var refused *TransitionError
	if errors.As(err, &refused) {
		return fmt.Errorf("%w: %s of %s at seq %d: %w", errContradicted, e.Type, agent.FQDN, e.Sequence, err)
	}
	return err
}

// project returns a copy of agent moved as its queue says, writing
// nothing: the state a request decides from, with the key of the last
// queued KEY_ROTATION. An agent already in an entry's state is left alone.
// It returns errContradicted wrapped for a move the table refuses.
func project(agent *Agent, queue []*PendingEntry) (*Agent, error) {
	// The moves set only the state, its time, the reason and the key, so a
	// shallow copy keeps them off the stored agent.
	projected := *agent
	for _, e := range queue {
		if e.Type == dnsidlog.LogEventKeyRotation {
			key, err := rotatedKey(e.Entry)
			if err != nil {
				return nil, err
			}
			projected.OperationalKey = key
		}
		move, err := terminalMove(e)
		if err != nil {
			return nil, err
		}
		if move == nil || projected.State == impliedStates[e.Type] {
			continue
		}
		if err := move(&projected); err != nil {
			return nil, contradicted(agent, e, err)
		}
	}
	return &projected, nil
}

// move makes in the store the move e implies, through transition, unless
// the agent is in that state already. It returns errContradicted wrapped
// for a move the transition table refuses, or the store's error.
func (r *Registry) move(ctx context.Context, agent *Agent, e *PendingEntry, m func(*Agent) error) (*Agent, error) {
	if m == nil || agent.State == impliedStates[e.Type] {
		return agent, nil
	}
	moved, err := r.transition(ctx, agent.FQDN, m)
	if err != nil {
		return agent, contradicted(agent, e, err)
	}
	return moved, nil
}

// resume settles the agent's queue under the claim the caller holds; the
// log walk runs within the resume timeout, the moves and the DNS sync
// under ctx. A row owes its store move, its place in the log and DNS that
// matches the store, and resume pays each without one blocking another:
// first every move, then the sync of the agent as the moves left it, then
// each entry in order through the log, stopping at the first step that
// fails and before any entry the store contradicts. A row is completed
// once the store holds its move and its head and DNS matches the store,
// so after a failed move the log may lead the store until a later run
// makes it, and a failed sync keeps every row. Each failure is recorded
// on its row and logged, a sync's on the last. resume is the only caller
// of Append and of the provider's writes. It returns the agent as last
// stored and whether rows are left, or the first move the store refused.
func (r *Registry) resume(ctx context.Context, fqdn string) (*Agent, bool, error) {
	// Attempts are recorded under ctx, so the timeout itself counts; once
	// ctx has ended nothing is logged or counted.
	record := func(e *PendingEntry, cause error) {
		err := r.journal.RecordAttempt(ctx, fqdn, e.Sequence, cause)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			r.metrics.journalFailures.WithLabelValues(journalWrite).Inc()
			r.logger.Error("journal write failed", "fqdn", fqdn, "seq", e.Sequence, "error", err)
		}
		r.metrics.attemptFailures.WithLabelValues(string(e.Type)).Inc()
		r.logger.Warn("a failure occurred while attempting a log entry", "fqdn", fqdn, "seq", e.Sequence, "type", e.Type, "error", cause)
	}
	queue, err := r.journal.Pending(ctx, fqdn)
	if err != nil {
		if ctx.Err() == nil {
			r.metrics.journalFailures.WithLabelValues(journalRead).Inc()
			r.logger.Error("journal read failed", "fqdn", fqdn, "error", err)
		}
		return nil, false, err
	}
	agent, err := r.store.GetAgent(ctx, fqdn)
	if len(queue) == 0 || err != nil {
		if err != nil && len(queue) > 0 {
			record(queue[0], err)
		}
		return agent, len(queue) > 0, err
	}

	var moveErr error
	stop := len(queue)
	for i, e := range queue {
		m, err := terminalMove(e)
		if err == nil {
			agent, err = r.move(ctx, agent, e, m)
		}
		if err == nil {
			continue
		}
		record(e, err)
		if m == nil || errors.Is(err, errContradicted) {
			stop = min(stop, i)
		} else if moveErr == nil {
			moveErr = err
		}
	}

	synced := r.sync(ctx, agent)
	if synced != nil {
		record(queue[len(queue)-1], synced)
	}

	bounded, cancel := context.WithTimeout(ctx, r.resumeTimeout)
	defer cancel()
	pending := stop < len(queue) || synced != nil
	for i, e := range queue[:stop] {
		if agent, err = r.logAndAdvance(bounded, agent, e, queue[i+1:]); err != nil {
			record(e, err)
			pending = true
			break
		}
		if synced != nil || terminal(e.Type) && agent.State != impliedStates[e.Type] {
			pending = true
			continue
		}
		if err := r.journal.Complete(bounded, fqdn, e.Sequence, agent.Head.Index); err != nil {
			record(e, err)
			pending = true
			break
		}
	}
	if moveErr != nil {
		return nil, false, moveErr
	}
	return agent, pending, nil
}

// terminal reports whether an entry of typ ends the agent: a REVOCATION or
// a RETIREMENT, whose store move is made before its finish.
func terminal(typ dnsidlog.LogEventType) bool {
	return typ == dnsidlog.LogEventRevocation || typ == dnsidlog.LogEventRetirement
}

// logAndAdvance brings the store's head up to e, appending e's bytes only
// when a lookup from its bound misses them. It is safe to repeat, though an
// uncertain append can still leave a copy in the log.
func (r *Registry) logAndAdvance(ctx context.Context, agent *Agent, e *PendingEntry, behind []*PendingEntry) (*Agent, error) {
	want, prev, err := r.headAfter(agent, e)
	if err != nil {
		return agent, err
	}
	head := agent.Head
	covered, err := r.covers(agent, want, behind)
	if err != nil {
		return agent, err
	}
	switch {
	case covered:
		// The store already holds e's head, or the head after a queued row that
		// chains back to e, so the log step is done: exit early.
		return agent, nil
	case head == nil && e.Type == dnsidlog.LogEventIssuance && want.Sequence == 0,
		head != nil && head.EventID == prev && head.Sequence+1 == want.Sequence:
	default:
		return agent, fmt.Errorf("%w: the %s entry of %s at seq %d does not follow the head", errContradicted, e.Type, e.FQDN, e.Sequence)
	}
	index, found, err := r.lookUp(ctx, e)
	if err != nil {
		return agent, err
	}
	if !found {
		if index, err = r.tlog.Append(ctx, e.Entry); err != nil {
			return agent, err
		}
		r.sawLogSize(index + 1)
	}
	want.Index = index
	advanced, err := r.advanceHead(ctx, e, want, !closes(behind))
	if err != nil {
		return agent, err
	}
	return advanced, nil
}

// covers reports whether the agent's head is want, or the head after a row
// in behind that chains back to it through the rows between. A failed DNS
// sync keeps finished rows, so the head can be past the row in hand.
func (r *Registry) covers(agent *Agent, want ChainHead, behind []*PendingEntry) (bool, error) {
	head := agent.Head
	for _, f := range behind {
		if head == nil || head.Sequence <= want.Sequence {
			break
		}
		next, prev, err := r.headAfter(agent, f)
		if err != nil {
			return false, err
		}
		if prev != want.EventID || next.Sequence != want.Sequence+1 {
			return false, nil
		}
		want = next
	}
	return head != nil && head.Sequence == want.Sequence && head.EventID == want.EventID, nil
}

// closes reports whether queue holds a REVOCATION or RETIREMENT, which
// decides the agent's state ahead of an ISSUANCE's finish.
func closes(queue []*PendingEntry) bool {
	return slices.ContainsFunc(queue, func(e *PendingEntry) bool {
		return e.Type == dnsidlog.LogEventRevocation || e.Type == dnsidlog.LogEventRetirement
	})
}

// advanceHead finishes e: it moves the agent's head to want, e's at its
// index, and for a KEY_ROTATION makes its new key the agent's in the same
// write. An ISSUANCE with activate also moves a PROVISIONING agent to
// ACTIVE; without it, or for an agent revoked meanwhile, the state stays.
func (r *Registry) advanceHead(ctx context.Context, e *PendingEntry, want ChainHead, activate bool) (*Agent, error) {
	return r.transition(ctx, e.FQDN, func(a *Agent) error {
		_, _, prev, err := entryChain(e.Entry)
		if err != nil {
			return err
		}
		// The store must still hold the head the entry was chained to, or
		// another writer moved the stream while the entry was appended.
		follows := a.Head != nil && a.Head.EventID == prev && a.Head.Sequence+1 == want.Sequence
		moved := fmt.Errorf("registry: the stream of %s moved while its %s entry was appended", a.FQDN, e.Type)
		switch e.Type {
		case dnsidlog.LogEventIssuance:
			if a.Head != nil {
				return moved
			}
			if activate && a.State == dnsidlog.AgentStateProvisioning {
				if err := a.Transition(dnsidlog.AgentStateActive, r.stamp()); err != nil {
					return err
				}
			}
		case dnsidlog.LogEventKeyRotation:
			if !follows {
				return moved
			}
			if err := rotateKey(a, e.Entry); err != nil {
				return err
			}
		default:
			if !follows {
				return moved
			}
		}
		a.Head = &want
		return nil
	})
}

// lookUp reports where the log holds e's exact bytes, among the agent's
// entries from FromSize on.
func (r *Registry) lookUp(ctx context.Context, e *PendingEntry) (uint64, bool, error) {
	logged, err := r.tlog.Find(ctx, e.FQDN, e.FromSize, 0)
	if err != nil {
		return 0, false, err
	}
	if len(logged) > 0 {
		r.sawLogSize(logged[len(logged)-1].Index + 1)
	}
	for _, l := range logged {
		if bytes.Equal(l.Entry, e.Entry) {
			return l.Index, true, nil
		}
	}
	return 0, false, nil
}

// ResumePending settles each agent's queue once, its log walk under the
// resume timeout, skipping an agent another call holds, and returns the
// rows still there afterwards, re-read so their attempts and last error
// are current: the entries it could not finish. A failure for one agent
// never stops the run; the error is the journal's, or ErrResumeRunning
// when the previous run has not finished, in which case nothing starts.
// A run that read every row sets the pending gauges from what it left;
// one the journal failed counts the failure and leaves them as they were.
// Every run sets the last-run gauge as it ends.
func (r *Registry) ResumePending(ctx context.Context) ([]*PendingEntry, error) {
	if !r.resumePendingSince.CompareAndSwap(0, max(r.now().UnixNano(), 1)) {
		return nil, ErrResumeRunning
	}
	defer func() {
		r.metrics.setLastRun(r.now())
		r.resumePendingSince.Store(0)
	}()
	journalFailed := func() {
		if ctx.Err() == nil {
			r.metrics.journalFailures.WithLabelValues(journalRead).Inc()
		}
	}
	pending, err := r.journal.List(ctx)
	if err != nil {
		journalFailed()
		return nil, fmt.Errorf("registry: listing pending log entries: %w", err)
	}
	var left []*PendingEntry
	for i, e := range pending {
		if i > 0 && pending[i-1].FQDN == e.FQDN {
			continue
		}
		if r.claim(e.FQDN) {
			_, _, _ = r.resume(ctx, e.FQDN)
			r.release(e.FQDN)
		}
		queue, err := r.journal.Pending(ctx, e.FQDN)
		if err != nil {
			journalFailed()
			return left, fmt.Errorf("registry: reading the pending log entries of %s: %w", e.FQDN, err)
		}
		left = append(left, queue...)
	}
	r.metrics.setPending(left, r.now())
	return left, nil
}

// Run appends each entry Submit acknowledges, and runs the resume pending
// process at once and every interval, each in its own goroutine, until ctx
// ends; it then waits for them and returns. While ctx is live, each run
// writes one warning per entry it could not finish, and each tick that
// finds a run still going writes one warning. Without Run, an acknowledged
// entry is appended only by a call to ResumePending.
func (r *Registry) Run(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var background sync.WaitGroup
	defer background.Wait()
	resumePending := func() {
		left, err := r.ResumePending(ctx)
		switch {
		case ctx.Err() != nil:
		case errors.Is(err, ErrResumeRunning):
			r.warnRunning()
		default:
			r.warnPending(left, err)
		}
	}
	background.Go(resumePending)
	for {
		select {
		case <-ctx.Done():
			return
		case name := <-r.acknowledged:
			background.Go(func() { _, _ = r.resumeAcknowledged(ctx, name) })
		case <-tick.C:
			background.Go(resumePending)
		}
	}
}

// warnRunning writes a warning with how long the running run of the resume
// pending process has taken, and nothing when that run has just ended.
func (r *Registry) warnRunning() {
	since := r.resumePendingSince.Load()
	if since == 0 {
		return
	}
	r.logger.Warn("the resume pending process is still running", "running_for", r.now().Sub(time.Unix(0, since)).Truncate(time.Second))
}

// warnPending writes a warning per entry a run of the resume pending
// process could not finish: the stuck-entry signal.
func (r *Registry) warnPending(left []*PendingEntry, err error) {
	if err != nil {
		r.logger.Warn("resuming pending log entries", "error", err)
	}
	now := r.now()
	for _, e := range left {
		r.logger.Warn("pending log entry", "fqdn", e.FQDN, "seq", e.Sequence, "type", e.Type, "age", now.Sub(e.MarkedAt).Truncate(time.Second), "attempts", e.Attempts, "last_error", e.LastError)
	}
}

// ApplyLogger sets the logger Run and every resume write to, slog.Default
// until it is called. Call it before Run or any request.
func (r *Registry) ApplyLogger(logger *slog.Logger) { r.logger = logger }

// LogBehindError reports a readable log size that does not cover a completed
// journal entry, due to stale publication or inconsistent backups.
type LogBehindError struct {
	Highest, Size uint64
}

func (e *LogBehindError) Error() string {
	return fmt.Sprintf("tlog: log does not cover completed entries; check publication and backup consistency: highest_index=%d log_size=%d", e.Highest, e.Size)
}

// CheckLog compares the highest index a finished entry recorded with the
// readable log size and returns a *LogBehindError when it does not reach
// it. A journal that finished nothing passes.
func (r *Registry) CheckLog(ctx context.Context) error {
	highest, ok, err := r.journal.HighestIndex(ctx)
	if err != nil {
		return fmt.Errorf("registry: reading the highest finished index: %w", err)
	}
	if !ok {
		return nil
	}
	size, err := r.tlog.Size(ctx)
	if err != nil {
		return fmt.Errorf("registry: reading the log's size: %w", err)
	}
	r.sawLogSize(size)
	if highest >= size {
		return &LogBehindError{Highest: highest, Size: size}
	}
	return nil
}

// sawLogSize raises the remembered log size to n. The log only grows, so
// a lower n is stale and changes nothing.
func (r *Registry) sawLogSize(n uint64) {
	for {
		seen := r.logSize.Load()
		if n <= seen || r.logSize.CompareAndSwap(seen, n) {
			return
		}
	}
}
