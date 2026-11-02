package registry

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ErrEntryIndeterminate reports a log write whose outcome is not known
// yet: the lookup, the append or the finish failed, and the entry stays
// in the journal for a retry or the resume pending process to resume. The caller
// retries with the same bytes.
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

// errEntryDropped is resume's answer when the pending entry was an orphan
// and its row is gone.
var errEntryDropped = errors.New("registry: the pending log entry was dropped")

// errEntryAbsent is resume's answer under keepIfAbsent when the log
// proves the entry absent; the row stays.
var errEntryAbsent = errors.New("registry: the pending log entry is not in the log")

// ifAbsent is what resume does with a pending entry the lookup proves is
// not in the log.
type ifAbsent int

const (
	// appendIfAbsent appends it: every write but a revoke's.
	appendIfAbsent ifAbsent = iota
	// keepIfAbsent appends nothing and keeps the row, which the revoke's
	// move makes an orphan: a revoke clearing a pending ISSUANCE.
	keepIfAbsent
)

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

// journalEntry records entry as the agent's pending entry before the
// store marks it. from is the log's Size, read before any store
// transaction. The caller holds fqdn in the running set. It returns
// ErrPendingEntryExists when the agent already has a row.
func (r *Registry) journalEntry(ctx context.Context, fqdn string, typ dnsidlog.LogEventType, entry []byte, from uint64) error {
	err := r.journal.Put(ctx, &PendingEntry{FQDN: fqdn, Type: typ, Entry: bytes.Clone(entry), FromSize: from, MarkedAt: r.now()})
	if err != nil && !errors.Is(err, ErrPendingEntryExists) {
		return fmt.Errorf("registry: journaling the %s entry of %s: %w", typ, fqdn, err)
	}
	return err
}

// entryProgress is where the store says a pending entry is.
type entryProgress int

const (
	entryOrphan   entryProgress = iota // never marked: nothing was appended
	entryMarked                        // marked, not finished
	entryFinished                      // finished, with the entry's index
)

// progress reads the agent as stored against its pending entry. An entry
// type with no finish yet is an error, so its row stays for an operator.
func progress(agent *Agent, e *PendingEntry) (entryProgress, uint64, error) {
	switch e.Type {
	case dnsidlog.LogEventIssuance:
		issuance := agent.Issuance
		if issuance == nil || issuance.EntryHash != hashHex(e.Entry) {
			return entryOrphan, 0, nil
		}
		switch issuance.State {
		case IssuanceAccepted:
			return entryFinished, issuance.Index, nil
		case IssuanceSubmitting:
			// An agent that left PROVISIONING meanwhile, by a revoke,
			// must never gain an ISSUANCE entry after the fact.
			if agent.State != dnsidlog.AgentStateProvisioning {
				return entryOrphan, 0, nil
			}
			return entryMarked, 0, nil
		}
		return entryOrphan, 0, nil
	case dnsidlog.LogEventRevocation, dnsidlog.LogEventRetirement:
		return successorProgress(agent, e, closingStates[e.Type])
	default:
		return 0, 0, fmt.Errorf("registry: no finish for a %s entry", e.Type)
	}
}

// successorProgress is progress for an entry the registry chained to the
// agent's head after moving it to state: finished when the head is the
// entry, marked when the head is the entry's predecessor, and an orphan
// otherwise, or when the agent is not in state.
func successorProgress(agent *Agent, e *PendingEntry, state dnsidlog.AgentState) (entryProgress, uint64, error) {
	if agent.State != state || agent.Head == nil {
		return entryOrphan, 0, nil
	}
	id, seq, prev, err := entryChain(e.Entry)
	if err != nil {
		return entryOrphan, 0, nil
	}
	switch {
	case agent.Head.EventID == id:
		return entryFinished, agent.Head.Index, nil
	case agent.Head.EventID == prev && agent.Head.Sequence+1 == seq:
		return entryMarked, 0, nil
	}
	return entryOrphan, 0, nil
}

// closingStates is the state each entry that ends a stream follows.
var closingStates = map[dnsidlog.LogEventType]dnsidlog.AgentState{
	dnsidlog.LogEventRevocation: dnsidlog.AgentStateRevoked,
	dnsidlog.LogEventRetirement: dnsidlog.AgentStateRetired,
}

// finishMove is the move that records the entry at index on the agent
// and advances its head to the entry: for ISSUANCE, the preparation
// accepted with its reference and the agent ACTIVE; for REVOCATION and
// RETIREMENT, the head alone, since the agent is REVOKED or RETIRED
// already.
func (r *Registry) finishMove(e *PendingEntry, index uint64) func(*Agent) error {
	hash := hashHex(e.Entry)
	return func(a *Agent) error {
		id, seq, prev, err := entryChain(e.Entry)
		if err != nil {
			return err
		}
		switch e.Type {
		case dnsidlog.LogEventIssuance:
			if a.Issuance == nil || a.Issuance.State != IssuanceSubmitting || a.Issuance.EntryHash != hash {
				return fmt.Errorf("registry: the ISSUANCE preparation of %s changed while its entry was appended", a.FQDN)
			}
			a.Issuance.State, a.Issuance.Index = IssuanceAccepted, index
			a.Issuance.LogRef = string(r.streamReference(a).FinalEventRef(index))
			if err := a.Transition(dnsidlog.AgentStateActive, r.now()); err != nil {
				return err
			}
			a.Head = &ChainHead{Sequence: 0, EventID: id, StateHash: r.agentStateHash(a), Index: index}
			return nil
		case dnsidlog.LogEventRevocation, dnsidlog.LogEventRetirement:
			if a.State != closingStates[e.Type] || a.Head == nil || a.Head.EventID != prev || a.Head.Sequence+1 != seq {
				return fmt.Errorf("registry: the stream of %s moved while its %s entry was appended", a.FQDN, e.Type)
			}
			a.Head = &ChainHead{Sequence: seq, EventID: id, StateHash: r.agentStateHash(a), Index: index}
			return nil
		default:
			return fmt.Errorf("registry: no finish for a %s entry", e.Type)
		}
	}
}

// resume finishes one pending entry: from the store, from the log, or by
// appending it. In order: an entry the store shows finished, or never
// marked, loses its row; one whose exact bytes the log holds at or after
// FromSize is finished with that index; any other is appended and
// finished, or with keepIfAbsent left as it is. appended says this call
// appended it. The caller holds fqdn in the running set, and resume is
// the only caller of Append. The lookup takes the agent's entries from
// Find and matches the exact bytes. It returns ErrNoPendingEntry,
// errEntryDropped, errEntryAbsent, ErrLogUnavailable when the registry
// has no log, ErrEntryIndeterminate wrapped when the lookup, the append
// or the finish failed, or the store's error.
func (r *Registry) resume(ctx context.Context, fqdn string, absent ifAbsent) (index uint64, appended bool, err error) {
	e, err := r.journal.Get(ctx, fqdn)
	if err != nil {
		return 0, false, err
	}
	agent, err := r.store.GetAgent(ctx, fqdn)
	state, index := entryOrphan, uint64(0)
	switch {
	case errors.Is(err, ErrAgentNotFound):
	case err != nil:
		return 0, false, err
	default:
		if state, index, err = progress(agent, e); err != nil {
			return 0, false, err
		}
	}
	switch state {
	case entryFinished:
		return index, false, r.journal.Complete(ctx, fqdn, index)
	case entryOrphan:
		if err := r.journal.Delete(ctx, fqdn); err != nil {
			return 0, false, err
		}
		return 0, false, errEntryDropped
	}

	if r.tlog == nil {
		return 0, false, fmt.Errorf("%w: %s has a pending %s entry and the registry has no log", ErrLogUnavailable, fqdn, e.Type)
	}
	index, found, err := r.lookUp(ctx, e)
	if err != nil {
		return 0, false, err
	}
	if !found {
		if absent == keepIfAbsent {
			return 0, false, errEntryAbsent
		}
		if index, err = r.tlog.Append(ctx, e.Entry); err != nil {
			return 0, false, indeterminate(e, "appending", err)
		}
		appended = true
	}
	return index, appended, r.finish(ctx, e, index)
}

// finish records e at index on the agent and completes its row. A finish
// that fails is ErrEntryIndeterminate wrapped, and the row stays.
func (r *Registry) finish(ctx context.Context, e *PendingEntry, index uint64) error {
	if _, err := r.transition(ctx, e.FQDN, r.finishMove(e, index)); err != nil {
		return indeterminate(e, "finishing", err)
	}
	// A row left behind is finished by the resume pending process, so the
	// answer stands whatever the journal says.
	_ = r.journal.Complete(ctx, e.FQDN, index)
	return nil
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
// an ErrEntryIndeterminate against the row under ctx; when ctx has ended
// too, the attempt is not counted.
func (r *Registry) resumeBounded(ctx context.Context, fqdn string, absent ifAbsent) (uint64, bool, error) {
	bounded, cancel := context.WithTimeout(ctx, r.resumeTimeout)
	defer cancel()
	index, appended, err := r.resume(bounded, fqdn, absent)
	var failed *indeterminateError
	if errors.As(err, &failed) {
		_ = r.journal.RecordAttempt(ctx, fqdn, failed.cause)
	}
	return index, appended, err
}

// ResumePending resumes every entry in the journal, each under the resume
// timeout, skipping an agent another call holds, and returns the rows still
// there afterwards, re-read so their attempts and last error are current:
// the entries it could not finish. A failure for one agent never stops
// the run; the error is the journal's, or ErrResumeRunning when the
// previous run has not finished, in which case nothing starts.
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
	for _, e := range pending {
		if r.claim(e.FQDN) {
			_, _, err := r.resumeBounded(ctx, e.FQDN, appendIfAbsent)
			r.release(e.FQDN)
			if err != nil && !errors.Is(err, ErrEntryIndeterminate) && !errors.Is(err, errEntryDropped) && !errors.Is(err, ErrNoPendingEntry) {
				_ = r.journal.RecordAttempt(ctx, e.FQDN, err)
			}
		}
		row, err := r.journal.Get(ctx, e.FQDN)
		switch {
		case errors.Is(err, ErrNoPendingEntry):
		case err != nil:
			return left, fmt.Errorf("registry: reading the pending log entry of %s: %w", e.FQDN, err)
		default:
			left = append(left, row)
		}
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
// process could not finish: the
// stuck-entry signal.
func (r *Registry) warnPending(left []*PendingEntry, err error) {
	if err != nil {
		r.logger.Warn("resuming pending log entries", "error", err)
	}
	now := r.now()
	for _, e := range left {
		r.logger.Warn("pending log entry", "fqdn", e.FQDN, "type", e.Type, "age", now.Sub(e.MarkedAt).Truncate(time.Second), "attempts", e.Attempts, "last_error", e.LastError)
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
// it. A registry with no log, or a journal that finished nothing, passes.
func (r *Registry) CheckLog(ctx context.Context) error {
	if r.tlog == nil {
		return nil
	}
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
