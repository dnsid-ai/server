package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// ErrEntryIndeterminate reports a log write whose outcome is not known
// yet: the lookup, the append or the finish failed, and the entry stays
// in the journal for the resume pending process to finish.
var ErrEntryIndeterminate = errors.New("registry: the log entry's submission is in progress and its outcome is not known")

// ErrLogUnavailable reports a write the log did not take before
// anything was journaled: nothing is resumed, so the caller submits
// again.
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

// journalEntry puts entry in the agent's queue at seq. from is the log's
// Size, read before. The caller holds fqdn in the running set.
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

// queuedMove is the store move e implies, at the entry's own reason and
// time: a REVOCATION's revoke and a RETIREMENT's retire. An ISSUANCE moves
// nothing until its finish, so its move is nil.
func queuedMove(e *PendingEntry) (func(*Agent) error, error) {
	state, ok := impliedStates[e.Type]
	if !ok {
		return nil, fmt.Errorf("registry: no finish for a %s entry", e.Type)
	}
	if e.Type == dnsidlog.LogEventIssuance {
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
// nothing: the state a request decides from. An agent already in an
// entry's state is left alone. It returns errContradicted wrapped for a
// move the table refuses.
func project(agent *Agent, queue []*PendingEntry) (*Agent, error) {
	// The moves set only the state, its time and the reason, so a shallow
	// copy keeps them off the stored agent.
	projected := *agent
	for _, e := range queue {
		move, err := queuedMove(e)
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

// applyMoves makes in the store the moves project computes, in order, each
// through transition so DNS is withdrawn with it. It needs no log, so a
// revoke takes effect while the log fails. It returns the agent as
// stored, and with the failing entry the transition's error, or
// errContradicted wrapped for a move the table refuses.
func (r *Registry) applyMoves(ctx context.Context, agent *Agent, queue []*PendingEntry) (*Agent, *PendingEntry, error) {
	for _, e := range queue {
		move, err := queuedMove(e)
		if err != nil {
			return agent, e, err
		}
		if move == nil || agent.State == impliedStates[e.Type] {
			continue
		}
		moved, err := r.transition(ctx, agent.FQDN, move)
		if err != nil {
			return agent, e, contradicted(agent, e, err)
		}
		agent = moved
	}
	return agent, nil, nil
}

// resume walks the agent's queue under the claim the caller holds. It
// first makes the store moves the queue calls for, then takes each entry
// in order against the agent's head: one the head already is gets its
// row completed, the next one is looked up from FromSize by its exact
// bytes, or appended, and finished, and any other is contradicted. The
// walk stops at the first entry that does not finish. resume is the only
// caller of Append. It returns the entry that failed with its error:
// ErrEntryIndeterminate wrapped for the log or the finish,
// errContradicted wrapped, or the store's error.
func (r *Registry) resume(ctx context.Context, fqdn string) (*PendingEntry, error) {
	queue, err := r.journal.Pending(ctx, fqdn)
	if err != nil || len(queue) == 0 {
		return nil, err
	}
	agent, err := r.store.GetAgent(ctx, fqdn)
	if errors.Is(err, ErrAgentNotFound) {
		return queue[0], fmt.Errorf("%w: the store holds no agent %s", errContradicted, fqdn)
	}
	if err != nil {
		return queue[0], err
	}
	agent, failed, err := r.applyMoves(ctx, agent, queue)
	if err != nil {
		return failed, err
	}
	for _, e := range queue {
		link, prev, err := r.link(agent, e)
		if err != nil {
			return e, err
		}
		head := agent.Head
		switch {
		case head != nil && head.EventID == link.EventID && head.Sequence == link.Sequence:
			if err := r.journal.Complete(ctx, fqdn, e.Sequence, head.Index); err != nil {
				return e, err
			}
			continue
		case head == nil && e.Type == dnsidlog.LogEventIssuance && link.Sequence == 0,
			head != nil && head.EventID == prev && head.Sequence+1 == link.Sequence:
		default:
			return e, fmt.Errorf("%w: the %s entry of %s at seq %d does not follow the head", errContradicted, e.Type, fqdn, e.Sequence)
		}
		index, found, err := r.lookUp(ctx, e)
		if err != nil {
			return e, err
		}
		if !found {
			if index, err = r.tlog.Append(ctx, e.Entry); err != nil {
				return e, indeterminate(e, "appending", err)
			}
		}
		link.Index = index
		if agent, err = r.finish(ctx, e, link); err != nil {
			return e, err
		}
	}
	return nil, nil
}

// finish advances the agent's head to link, e's at its index, and
// completes e's row. An ISSUANCE also records its index and reference on
// the preparation as accepted and moves a PROVISIONING agent to ACTIVE;
// an agent revoked meanwhile stays REVOKED. A finish that fails is
// ErrEntryIndeterminate wrapped, and the row stays.
func (r *Registry) finish(ctx context.Context, e *PendingEntry, link ChainHead) (*Agent, error) {
	agent, err := r.transition(ctx, e.FQDN, func(a *Agent) error {
		_, _, prev, err := entryChain(e.Entry)
		if err != nil {
			return err
		}
		if e.Type == dnsidlog.LogEventIssuance {
			if a.Head != nil || a.Issuance == nil || a.Issuance.State != IssuancePrepared {
				return fmt.Errorf("registry: the ISSUANCE preparation of %s changed while its entry was appended", a.FQDN)
			}
			a.Issuance.State, a.Issuance.EntryHash, a.Issuance.Index = IssuanceAccepted, hashHex(e.Entry), link.Index
			a.Issuance.LogRef = string(r.streamReference(a).FinalEventRef(link.Index))
			if a.State == dnsidlog.AgentStateProvisioning {
				if err := a.Transition(dnsidlog.AgentStateActive, r.now()); err != nil {
					return err
				}
			}
		} else if a.Head == nil || a.Head.EventID != prev || a.Head.Sequence+1 != link.Sequence {
			return fmt.Errorf("registry: the stream of %s moved while its %s entry was appended", a.FQDN, e.Type)
		}
		a.Head = &link
		return nil
	})
	if err != nil {
		return nil, indeterminate(e, "finishing", err)
	}
	if err := r.journal.Complete(ctx, e.FQDN, e.Sequence, link.Index); err != nil {
		return nil, indeterminate(e, "completing", err)
	}
	return agent, nil
}

// lookUp reports where the log holds e's exact bytes, among the agent's
// entries from FromSize on.
func (r *Registry) lookUp(ctx context.Context, e *PendingEntry) (uint64, bool, error) {
	logged, err := r.tlog.Find(ctx, e.FQDN, e.FromSize)
	if err != nil {
		return 0, false, indeterminate(e, "looking up", err)
	}
	for _, l := range logged {
		if bytes.Equal(l.Entry, e.Entry) {
			return l.Index, true, nil
		}
	}
	return 0, false, nil
}

// indeterminateError is a failure to do something with a pending entry:
// it is ErrEntryIndeterminate and its cause.
type indeterminateError struct {
	doing string
	entry *PendingEntry
	cause error
}

func indeterminate(e *PendingEntry, doing string, cause error) *indeterminateError {
	return &indeterminateError{doing: doing, entry: e, cause: cause}
}

func (e *indeterminateError) Error() string {
	return fmt.Sprintf("%v: %s the %s entry of %s: %v", ErrEntryIndeterminate, e.doing, e.entry.Type, e.entry.FQDN, e.cause)
}

func (e *indeterminateError) Unwrap() []error { return []error{ErrEntryIndeterminate, e.cause} }

// resumeBounded is resume under the registry's resume timeout. It counts
// a failure against the entry that failed, under ctx, keeping the cause
// of an ErrEntryIndeterminate; when ctx has ended too, the attempt is not
// counted.
func (r *Registry) resumeBounded(ctx context.Context, fqdn string) error {
	bounded, cancel := context.WithTimeout(ctx, r.resumeTimeout)
	defer cancel()
	failed, err := r.resume(bounded, fqdn)
	if failed != nil {
		cause := err
		var log *indeterminateError
		if errors.As(err, &log) {
			cause = log.cause
		}
		_ = r.journal.RecordAttempt(ctx, fqdn, failed.Sequence, cause)
	}
	return err
}

// ResumePending walks each agent's queue once, under the resume timeout,
// skipping an agent another call holds, and returns the rows still there
// afterwards, re-read so their attempts and last error are current: the
// entries it could not finish. A failure for one agent never stops the
// run; the error is the journal's, or ErrResumeRunning when the previous
// run has not finished, in which case nothing starts.
func (r *Registry) ResumePending(ctx context.Context) ([]*PendingEntry, error) {
	if !r.resumePendingRunning.CompareAndSwap(false, true) {
		return nil, ErrResumeRunning
	}
	defer r.resumePendingRunning.Store(false)
	pending, err := r.journal.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("registry: listing pending log entries: %w", err)
	}
	var left []*PendingEntry
	for i, e := range pending {
		if i > 0 && pending[i-1].FQDN == e.FQDN {
			continue
		}
		if r.claim(e.FQDN) {
			_ = r.resumeBounded(ctx, e.FQDN)
			r.release(e.FQDN)
		}
		queue, err := r.journal.Pending(ctx, e.FQDN)
		if err != nil {
			return left, fmt.Errorf("registry: reading the pending log entries of %s: %w", e.FQDN, err)
		}
		left = append(left, queue...)
	}
	return left, nil
}

// Run appends each entry Activate acknowledges in its own goroutine, and
// drives the resume pending process at once and every interval, until ctx
// ends; it then waits for those appends and returns. Each run while ctx is
// live writes one warning per entry it could not finish. Without Run, an
// acknowledged entry is appended only by a call to ResumePending.
func (r *Registry) Run(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var appends sync.WaitGroup
	defer appends.Wait()
	resumePending := func() {
		left, err := r.ResumePending(ctx)
		if !errors.Is(err, ErrResumeRunning) && ctx.Err() == nil {
			r.warnPending(left, err)
		}
	}
	resumePending()
	for {
		select {
		case <-ctx.Done():
			return
		case name := <-r.acknowledged:
			appends.Go(func() { _ = r.resumeAcknowledged(ctx, name) })
		case <-tick.C:
			resumePending()
		}
	}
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

// ApplyLogger sets the logger Run writes its warnings to, slog.Default
// until it is called. Call it before Run.
func (r *Registry) ApplyLogger(logger *slog.Logger) { r.logger = logger }

// LogBehindError reports a log older than the journal's record of it: an
// entry was finished at Highest, which the log's Size no longer covers,
// so the log was restored from before the store and the journal.
type LogBehindError struct {
	Highest, Size uint64
}

func (e *LogBehindError) Error() string {
	return fmt.Sprintf("tlog: the log is older than the store and the journal; restore all three from one backup: highest_index=%d log_size=%d", e.Highest, e.Size)
}

// CheckLog compares the highest index a finished entry recorded with the
// log's Size and returns a *LogBehindError when the log does not reach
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
	if highest >= size {
		return &LogBehindError{Highest: highest, Size: size}
	}
	return nil
}
