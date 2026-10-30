package registry

import (
	"context"
	"errors"
	"sync"
	"time"
)

// The log writer's batching: it collects pending entries for
// writerInterval after the first arrives, or until it holds
// writerBatchSize, then queues them all and awaits one checkpoint.
const (
	writerInterval  = 100 * time.Millisecond
	writerBatchSize = 256
)

// errWriterStopped is the cause recorded against an entry the log writer
// did not take because Close stopped it.
var errWriterStopped = errors.New("registry: the log writer has stopped")

// write is one pending entry handed to the log writer and the channel its
// result comes back on.
type write struct {
	entry *PendingEntry
	done  chan writeResult
}

type writeResult struct {
	index uint64
	err   error
}

// logWriter is the one goroutine that appends to the log. writing holds
// each agent whose entry it has taken and not finished, so claim refuses
// the agent until then.
type logWriter struct {
	writes   chan *write
	stop     chan struct{}
	stopped  chan struct{}
	cancel   context.CancelFunc
	once     sync.Once
	interval time.Duration
	writing  map[string]struct{}
}

// startWriter starts the log writer; Close stops it.
func (r *Registry) startWriter() {
	ctx, cancel := context.WithCancel(context.Background())
	r.writer = logWriter{
		writes:   make(chan *write),
		stop:     make(chan struct{}),
		stopped:  make(chan struct{}),
		cancel:   cancel,
		interval: writerInterval,
		writing:  map[string]struct{}{},
	}
	go r.runWriter(ctx)
}

// Close stops the log writer, waiting within ctx for the batch it is
// writing; an entry it has not taken stays in the journal for the next
// pass. Call it before the log and the journal close. It returns ctx's
// error when ctx ends first, and the batch is then abandoned.
func (r *Registry) Close(ctx context.Context) error {
	r.writer.once.Do(func() { close(r.writer.stop) })
	select {
	case <-r.writer.stopped:
		return nil
	case <-ctx.Done():
		r.writer.cancel()
		<-r.writer.stopped
		return ctx.Err()
	}
}

// writeEntry hands e to the log writer and waits for it to be appended and
// finished, or for ctx to end, which leaves the writer to finish it. The
// caller holds e's agent in the running set. An error is
// ErrEntryIndeterminate wrapped.
func (r *Registry) writeEntry(ctx context.Context, e *PendingEntry) (uint64, error) {
	w := &write{entry: e, done: make(chan writeResult, 1)}
	r.setWriting(e.FQDN, true)
	select {
	case r.writer.writes <- w:
	case <-r.writer.stop:
		r.setWriting(e.FQDN, false)
		return 0, r.attemptFailed(ctx, e, "appending", errWriterStopped)
	case <-ctx.Done():
		r.setWriting(e.FQDN, false)
		return 0, r.attemptFailed(ctx, e, "appending", ctx.Err())
	}
	select {
	case res := <-w.done:
		return res.index, res.err
	case <-ctx.Done():
		return 0, r.attemptFailed(ctx, e, "appending", ctx.Err())
	}
}

func (r *Registry) setWriting(fqdn string, on bool) {
	r.runningMu.Lock()
	defer r.runningMu.Unlock()
	if on {
		r.writer.writing[fqdn] = struct{}{}
	} else {
		delete(r.writer.writing, fqdn)
	}
}

// runWriter collects batches until Close. A batch cut short by Close is
// answered with errWriterStopped, its entries left in the journal.
func (r *Registry) runWriter(ctx context.Context) {
	defer close(r.writer.stopped)
	for {
		var batch []*write
		select {
		case w := <-r.writer.writes:
			batch = append(batch, w)
		case <-r.writer.stop:
			return
		}
		timer := time.NewTimer(r.writer.interval)
	collect:
		for len(batch) < writerBatchSize {
			select {
			case w := <-r.writer.writes:
				batch = append(batch, w)
			case <-timer.C:
				break collect
			case <-r.writer.stop:
				timer.Stop()
				for _, w := range batch {
					r.answer(w, 0, r.attemptFailed(ctx, w.entry, "appending", errWriterStopped))
				}
				return
			}
		}
		timer.Stop()
		r.writeBatch(ctx, batch)
	}
}

// writeBatch queues every entry of batch, awaits one checkpoint covering
// them all, and finishes each, all under the resume timeout.
func (r *Registry) writeBatch(ctx context.Context, batch []*write) {
	ctx, cancel := context.WithTimeout(ctx, r.resumeTimeout)
	defer cancel()
	indices, errs := make([]uint64, len(batch)), make([]error, len(batch))
	var wg sync.WaitGroup
	for i, w := range batch {
		wg.Go(func() { indices[i], errs[i] = r.tlog.Queue(ctx, w.entry.Entry) })
	}
	wg.Wait()
	var last uint64
	queued := false
	for i := range batch {
		if errs[i] == nil {
			last, queued = max(last, indices[i]), true
		}
	}
	if queued {
		if err := r.tlog.Await(ctx, last); err != nil {
			for i := range errs {
				if errs[i] == nil {
					errs[i] = err
				}
			}
		}
	}
	for i, w := range batch {
		wg.Go(func() {
			if errs[i] != nil {
				r.answer(w, 0, r.attemptFailed(ctx, w.entry, "appending", errs[i]))
				return
			}
			r.answer(w, indices[i], r.finish(ctx, w.entry, indices[i]))
		})
	}
	wg.Wait()
}

// answer frees w's agent for the next claim and sends the result to w's
// caller, who may have stopped waiting.
func (r *Registry) answer(w *write, index uint64, err error) {
	r.setWriting(w.entry.FQDN, false)
	w.done <- writeResult{index, err}
}
