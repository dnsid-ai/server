package registry_test

import (
	"bytes"
	"context"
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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/registry/journal"
)

// faultyLog wraps a real log: Append fails with appendErr instead of
// appending, or with afterErr once the real append landed, and Find
// fails with lookupErr. With started and release set, Append signals and
// waits before anything else. With wedged set, Size and Find wait for
// their context to end, as a log whose checkpoint never catches up. With
// broken set, Size, Find and Append all fail with it.
type faultyLog struct {
	*tessera.Log
	appendErr, afterErr, lookupErr error
	broken                         error
	started, release               chan struct{}
	sizeStarted, sizeRelease       chan struct{}
	findStarted, findRelease       chan struct{}
	wedged                         bool
	appends                        atomic.Int32
}

func (l *faultyLog) Size(ctx context.Context) (uint64, error) {
	if l.broken != nil {
		return 0, l.broken
	}
	if l.wedged {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	if l.sizeStarted != nil {
		l.sizeStarted <- struct{}{}
		<-l.sizeRelease
	}
	return l.Log.Size(ctx)
}

func (l *faultyLog) Append(ctx context.Context, entry []byte) (uint64, error) {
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

func (l *faultyLog) Find(ctx context.Context, fqdn string, from uint64) ([]registry.LoggedEntry, error) {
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
	return l.Log.Find(ctx, fqdn, from)
}

// heldJournal is a journal whose next Get, once armed, signals started
// and waits for release.
type heldJournal struct {
	registry.Journal
	armed            atomic.Bool
	started, release chan struct{}
}

func (j *heldJournal) Get(ctx context.Context, fqdn string) (*registry.PendingEntry, error) {
	if j.armed.CompareAndSwap(true, false) {
		j.started <- struct{}{}
		<-j.release
	}
	return j.Journal.Get(ctx, fqdn)
}

// assertLogSize checks how many entries the log holds: each test has one
// agent, so one is one ISSUANCE in its stream.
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
	provider := &recordingProvider{Provider: dnsmemory.New("agents.example.test")}
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: provider, TransparencyLog: l, Journal: j})
	key, _ := publicJWK(t)
	_, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	prepared, _, err := r.PrepareIssuance(context.Background(), recordFQDN)
	require.NoError(t, err)
	return r, provider, store, countersign(t, entryLR(t, prepared), prepared, operationalProvider(t))
}

func agentState(t *testing.T, store registry.Store) (dnsidlog.AgentState, registry.IssuanceState) {
	t.Helper()
	agent, err := store.GetAgent(context.Background(), recordFQDN)
	require.NoError(t, err)
	return agent.State, agent.Issuance.State
}

// TestActivateRecovers: a submit is acknowledged whatever the log does
// after, the same bytes answer submitting until the entry is finished, a
// background resume that fails leaves the row for the pass, and busy
// answers only a submit not yet marked.
func TestActivateRecovers(t *testing.T) {
	ctx := context.Background()
	finishedByPass := func(t *testing.T, r *registry.Registry, entry []byte) {
		t.Helper()
		again, err := r.Activate(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, registry.IssuanceSubmitting, again.State, "the same bytes before the pass")
		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left, "the pass finishes the entry")
		result, err := r.Activate(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, registry.IssuanceAccepted, result.State)
		assert.Equal(t, uint64(0), result.Index)
	}

	t.Run("append errors", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		j := registry.NewMemoryJournal()
		r, _, store, entry := recovering(t, l, j)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, registry.ErrEntryIndeterminate, "the background resume fails")
		state, issuance := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, state)
		assert.Equal(t, registry.IssuanceSubmitting, issuance)
		row, err := j.Get(ctx, recordFQDN)
		require.NoError(t, err, "the entry stays in the journal")
		assert.Equal(t, entry, row.Entry)
		assert.Equal(t, 1, row.Attempts)

		finishedByPass(t, r, entry)
		_, err = j.Get(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrNoPendingEntry)
		assertLogSize(t, l, 1)
	})
	t.Run("append lands and reports an error", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), afterErr: assert.AnError}
		r, _, store, entry := recovering(t, l, nil)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, registry.ErrEntryIndeterminate)

		finishedByPass(t, r, entry)
		assert.Equal(t, int32(1), l.appends.Load(), "nothing is appended again")
		assertLogSize(t, l, 1)
		state, _ := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateActive, state)
	})
	t.Run("slow append", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), started: make(chan struct{}, 1), release: make(chan struct{})}
		r, _, _, entry := recovering(t, l, nil)
		result, err := r.Activate(ctx, recordFQDN, entry)
		require.NoError(t, err)
		require.Equal(t, registry.IssuanceSubmitting, result.State)
		done := make(chan error)
		go func() { done <- registry.ResumeNext(ctx, r) }()
		<-l.started
		again, err := r.Activate(ctx, recordFQDN, entry)
		require.NoError(t, err, "a duplicate during the append is not busy")
		assert.Equal(t, registry.IssuanceSubmitting, again.State)
		_, err = r.Activate(ctx, recordFQDN, []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrPreparationMismatch, "other bytes meanwhile")
		assert.ErrorIs(t, registry.ResumeAcknowledged(ctx, r, recordFQDN), registry.ErrEntryBusy)
		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Len(t, left, 1, "the pass skips the agent the resume holds")
		close(l.release)
		require.NoError(t, <-done)
		assertLogSize(t, l, 1)
	})
	t.Run("a second first submit before the mark", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), sizeStarted: make(chan struct{}, 1), sizeRelease: make(chan struct{})}
		r, _, _, entry := recovering(t, l, nil)
		done := make(chan error)
		go func() {
			_, err := r.Activate(ctx, recordFQDN, entry)
			done <- err
		}()
		<-l.sizeStarted
		_, err := r.Activate(ctx, recordFQDN, entry)
		assert.ErrorIs(t, err, registry.ErrEntryBusy)
		l.sizeStarted = nil
		close(l.sizeRelease)
		require.NoError(t, <-done)
	})
	t.Run("a full channel drops the name and the pass finishes it", func(t *testing.T) {
		l := openLog(t)
		r, _, _, entry := recovering(t, l, nil)
		registry.DropAcknowledged(r)
		result, err := r.Activate(ctx, recordFQDN, entry)
		require.NoError(t, err)
		require.Equal(t, registry.IssuanceSubmitting, result.State)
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
		assert.Empty(t, left, "the row is deleted")
		assertLogSize(t, l, 1)
		state, _ := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateActive, state)
	})
	t.Run("orphan", func(t *testing.T) {
		l := openLog(t)
		j := registry.NewMemoryJournal()
		r, _, store, entry := recovering(t, l, j)
		require.NoError(t, j.Put(ctx, &registry.PendingEntry{FQDN: recordFQDN, Type: dnsidlog.LogEventIssuance, Entry: entry, MarkedAt: t0}))

		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left, "a row the store never marked is deleted")
		assertLogSize(t, l, 0)
		state, issuance := agentState(t, store)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, state)
		assert.Equal(t, registry.IssuancePrepared, issuance)

		require.NoError(t, j.Put(ctx, &registry.PendingEntry{FQDN: recordFQDN, Type: dnsidlog.LogEventIssuance, Entry: entry, MarkedAt: t0}))
		result, err := activate(ctx, r, recordFQDN, entry)
		require.NoError(t, err, "a submit drops an orphan in its way")
		assert.Equal(t, registry.IssuanceAccepted, result.State)
		assertLogSize(t, l, 1)
	})
	t.Run("another entry while in flight", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		r, _, _, entry := recovering(t, l, nil)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, registry.ErrEntryIndeterminate)
		_, err = r.Activate(ctx, recordFQDN, []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrPreparationMismatch)
	})
	t.Run("agent revoked while in flight", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		j := registry.NewMemoryJournal()
		r, _, store, entry := recovering(t, l, j)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, registry.ErrEntryIndeterminate)
		putInState(t, store, dnsidlog.AgentStateRevoked)

		_, err = r.Activate(ctx, recordFQDN, entry)
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused, "a retry for a revoked agent is refused")
		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left, "the pass drops the row")
		assertLogSize(t, l, 0)
	})
	t.Run("lookup fails", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		j := registry.NewMemoryJournal()
		r, _, store, entry := recovering(t, l, j)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, registry.ErrEntryIndeterminate)

		l.lookupErr = assert.AnError
		assert.ErrorIs(t, registry.ResumeAcknowledged(ctx, r, recordFQDN), registry.ErrEntryIndeterminate)
		row, err := j.Get(ctx, recordFQDN)
		require.NoError(t, err)
		assert.Equal(t, 2, row.Attempts)
		assert.Equal(t, assert.AnError.Error(), row.LastError)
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
			require.ErrorIs(t, err, registry.ErrEntryIndeterminate)
			require.NoError(t, first.Close(ctx))
			require.NoError(t, firstJournal.Close())

			l, j := openFiles()
			t.Cleanup(func() { _ = l.Close(ctx); _ = j.Close() })
			r := newRegistry(t, store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: provider, TransparencyLog: l, Journal: j})
			left, err := r.ResumePending(ctx)
			require.NoError(t, err)
			assert.Empty(t, left)
			state, issuance := agentState(t, store)
			assert.Equal(t, dnsidlog.AgentStateActive, state)
			assert.Equal(t, registry.IssuanceAccepted, issuance)
			assertLogSize(t, l, 1)
			found, err := l.Find(ctx, recordFQDN, 0)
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
	require.ErrorIs(t, err, registry.ErrEntryIndeterminate)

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

	result, err := r.Activate(ctx, recordFQDN, entry)
	require.NoError(t, err)
	require.Equal(t, registry.IssuanceSubmitting, result.State)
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
	require.NoError(t, pending.Put(ctx, &registry.PendingEntry{FQDN: agent.FQDN, Type: dnsidlog.LogEventKeyRotation, Entry: []byte("entry"), MarkedAt: t0.Add(-time.Hour)}))

	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(runCtx, time.Hour)
	}()
	want := `level=WARN msg="pending log entry" fqdn=` + agent.FQDN + ` type=KEY_ROTATION age=1h0m0s attempts=1 last_error="registry: no finish for a KEY_ROTATION entry"`
	assert.Eventually(t, func() bool { return strings.Contains(logs.String(), want) }, 5*time.Second, 10*time.Millisecond)
	stop()
	<-done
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
// the first submit's wait for the log's size ends with its request.
func TestResumeIsBounded(t *testing.T) {
	ctx := context.Background()

	t.Run("one pass at a time", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		r, _, store, entry := recovering(t, l, nil)
		_, err := activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, registry.ErrEntryIndeterminate)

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
		require.ErrorIs(t, err, registry.ErrEntryIndeterminate)

		l.wedged = true
		start := time.Now()
		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		require.Len(t, left, 1, "the entry is left for the next pass")
		assert.Equal(t, 2, left[0].Attempts, "the timeout counts as an attempt")
		assert.Contains(t, left[0].LastError, context.DeadlineExceeded.Error())

		_, err = activate(ctx, r, recordFQDN, entry)
		assert.ErrorIs(t, err, registry.ErrEntryIndeterminate, "a retry is bounded too")
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 2*time.Second)
	})
	t.Run("the first submit's wait ends with its request", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), wedged: true}
		j := registry.NewMemoryJournal()
		r, _, store, entry := recovering(t, l, j)
		reqCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		_, err := activate(reqCtx, r, recordFQDN, entry)
		assert.ErrorIs(t, err, registry.ErrLogUnavailable, "nothing was journaled, so nothing will be resumed")
		assert.NotErrorIs(t, err, registry.ErrEntryIndeterminate)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		list, err := j.List(ctx)
		require.NoError(t, err)
		assert.Empty(t, list, "nothing was journaled")
		_, issuance := agentState(t, store)
		assert.Equal(t, registry.IssuancePrepared, issuance)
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

// TestRevokeRecovers: a revoke clears a pending ISSUANCE before its own
// entry, a REVOCATION whose append failed stays for the pass with the
// revoke answered, and the pass or a replay appends it once.
func TestRevokeRecovers(t *testing.T) {
	ctx := context.Background()
	// pendingIssuance leaves the agent's ISSUANCE journaled and marked,
	// appended to the log when landed is set.
	pendingIssuance := func(t *testing.T, landed bool) (*faultyLog, *revoking, registry.Journal) {
		t.Helper()
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		if landed {
			l.appendErr, l.afterErr = nil, assert.AnError
		}
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		_, err := activate(ctx, s.r, recordFQDN, s.entry)
		require.ErrorIs(t, err, registry.ErrEntryIndeterminate)
		return l, s, j
	}
	t.Run("pending ISSUANCE found", func(t *testing.T) {
		l, s, _ := pendingIssuance(t, true)
		agent, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, []registry.EventType{registry.EventCreated, registry.EventReady, registry.EventRevoked}, s.sink.types())
		assertLogSize(t, l, 2)
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1)
	})
	t.Run("pending ISSUANCE absent", func(t *testing.T) {
		l, s, j := pendingIssuance(t, false)
		agent, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Nil(t, agent.Head, "the revoke is a cancel")
		_, err = j.Get(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrNoPendingEntry, "the row was dropped")
		assertLogSize(t, l, 0)
		_, err = activate(ctx, s.r, recordFQDN, s.entry)
		var refused *registry.TransitionError
		assert.ErrorAs(t, err, &refused, "the ISSUANCE can no longer land")
		assertLogSize(t, l, 0)
	})
	t.Run("a duplicate submit racing a cancel", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), findStarted: make(chan struct{}, 1), findRelease: make(chan struct{})}
		j := &heldJournal{Journal: registry.NewMemoryJournal(), started: make(chan struct{}, 1), release: make(chan struct{})}
		s := newRevoking(t, l, j)
		result, err := s.r.Activate(ctx, recordFQDN, s.entry)
		require.NoError(t, err)
		require.Equal(t, registry.IssuanceSubmitting, result.State)

		revoked := make(chan error)
		go func() {
			_, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
			revoked <- err
		}()
		<-l.findStarted
		j.armed.Store(true)
		duplicate := make(chan error)
		go func() {
			_, err := s.r.Activate(ctx, recordFQDN, s.entry)
			duplicate <- err
		}()
		<-j.started
		close(l.findRelease)
		require.NoError(t, <-revoked)
		close(j.release)
		var refused *registry.TransitionError
		require.ErrorAs(t, <-duplicate, &refused, "the cancel removed the row on purpose")
		assert.Equal(t, dnsidlog.AgentStateRevoked, refused.From)
		assertLogSize(t, l, 0)
	})
	t.Run("revoke after the acknowledgement, before the resume", func(t *testing.T) {
		l := openLog(t)
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		result, err := s.r.Activate(ctx, recordFQDN, s.entry)
		require.NoError(t, err)
		require.Equal(t, registry.IssuanceSubmitting, result.State)
		agent, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Nil(t, agent.Head, "the revoke is a cancel")
		_, err = j.Get(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrNoPendingEntry, "the row was dropped")

		require.NoError(t, registry.ResumeNext(ctx, s.r), "the resume finds nothing to do")
		assertLogSize(t, l, 0)
		_, err = s.r.Activate(ctx, recordFQDN, s.entry)
		var refused *registry.TransitionError
		assert.ErrorAs(t, err, &refused)
	})
	// A cancel the provider refuses leaves the agent as a crash before the
	// move does: PROVISIONING, its ISSUANCE marked and the row kept.
	refusedCancel := func(t *testing.T) (*faultyLog, *revoking, registry.Journal) {
		t.Helper()
		l, s, j := pendingIssuance(t, false)
		s.provider.refuse = errors.New("provider down")
		_, _, err := s.r.Cancel(ctx, recordFQDN)
		require.ErrorIs(t, err, s.provider.refuse)
		s.provider.refuse = nil
		agent := s.agent(t)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
		assert.Equal(t, registry.IssuanceSubmitting, agent.Issuance.State)
		row, err := j.Get(ctx, recordFQDN)
		require.NoError(t, err, "the row stays")
		assert.Equal(t, dnsidlog.LogEventIssuance, row.Type)
		assertLogSize(t, l, 0)
		return l, s, j
	}
	t.Run("withdrawal refused, then the activation retried", func(t *testing.T) {
		l, s, _ := refusedCancel(t)
		_, err := activate(ctx, s.r, recordFQDN, s.entry)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assertLogSize(t, l, 1)
	})
	t.Run("withdrawal refused, then a restart", func(t *testing.T) {
		l, s, j := refusedCancel(t)
		r := newRegistry(t, s.store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: s.provider, TransparencyLog: l, Journal: j})
		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assertLogSize(t, l, 1)
	})
	t.Run("cancel finds the pending ISSUANCE", func(t *testing.T) {
		l, s, _ := pendingIssuance(t, true)
		_, _, err := s.r.Cancel(ctx, recordFQDN)
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assertLogSize(t, l, 1)
	})
	t.Run("lookup fails", func(t *testing.T) {
		l, s, j := pendingIssuance(t, false)
		l.lookupErr = assert.AnError
		_, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		assert.ErrorIs(t, err, registry.ErrEntryIndeterminate)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, s.agent(t).State)
		_, err = j.Get(ctx, recordFQDN)
		assert.NoError(t, err, "the row stays")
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
		agent, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err, "the revoke stands")
		assert.True(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
		assert.Equal(t, 1, s.provider.removes, "the records were withdrawn")
		row, err := j.Get(ctx, recordFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.LogEventRevocation, row.Type)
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
	t.Run("replay while the REVOCATION is pending", func(t *testing.T) {
		l, s, j := pendingRevocation(t, false)
		_, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		assert.False(t, pending, "the replay appended it")
		_, err = j.Get(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrNoPendingEntry)
		assertLogSize(t, l, 2)
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRevocation), 1)
	})
	t.Run("replay while the log still fails", func(t *testing.T) {
		l, s, _ := pendingRevocation(t, false)
		l.lookupErr = assert.AnError
		agent, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
		require.NoError(t, err)
		assert.True(t, pending, "the marker stays")
		assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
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
	_, pending, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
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

// TestClosingEntryKeptAcrossEnds: a pending REVOCATION or RETIREMENT
// that a retire or revoke meets is appended, never dropped, and the call
// is refused.
func TestClosingEntryKeptAcrossEnds(t *testing.T) {
	ctx := context.Background()
	for typ, end := range map[dnsidlog.LogEventType]func(*registry.Registry) error{
		dnsidlog.LogEventRevocation: func(r *registry.Registry) error { _, _, err := r.Retire(ctx, recordFQDN); return err },
		dnsidlog.LogEventRetirement: func(r *registry.Registry) error {
			_, _, err := r.Revoke(ctx, recordFQDN, "keyCompromise")
			return err
		},
	} {
		t.Run(string(typ), func(t *testing.T) {
			l := &faultyLog{Log: openLog(t)}
			j := registry.NewMemoryJournal()
			s := newRevoking(t, l, j)
			s.activate(t)
			l.appendErr = assert.AnError
			var pending bool
			var err error
			if typ == dnsidlog.LogEventRevocation {
				_, pending, err = s.r.Revoke(ctx, recordFQDN, "keyCompromise")
			} else {
				_, pending, err = s.r.Retire(ctx, recordFQDN)
			}
			require.NoError(t, err)
			require.True(t, pending)

			l.lookupErr = assert.AnError
			var refused *registry.TransitionError
			require.ErrorAs(t, end(s.r), &refused, "the log still fails")
			row, err := j.Get(ctx, recordFQDN)
			require.NoError(t, err, "the row stays")
			assert.Equal(t, typ, row.Type)

			l.lookupErr = nil
			require.ErrorAs(t, end(s.r), &refused, "the log answers")
			_, err = j.Get(ctx, recordFQDN)
			assert.ErrorIs(t, err, registry.ErrNoPendingEntry)
			assert.Len(t, entriesOf(t, l, typ), 1, "appended, not dropped")
			assert.Equal(t, uint64(1), s.agent(t).Head.Sequence)
		})
	}
}

// TestRetireRecovers: a RETIREMENT whose append failed stays for the pass
// with the retire answered, and the pass or a replay appends it once.
func TestRetireRecovers(t *testing.T) {
	ctx := context.Background()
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
		agent, pending, err := s.r.Retire(ctx, recordFQDN)
		require.NoError(t, err, "the retire stands")
		assert.True(t, pending)
		assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
		assert.Equal(t, 1, s.provider.removes, "the records were withdrawn")
		row, err := j.Get(ctx, recordFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.LogEventRetirement, row.Type)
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
	t.Run("pending ISSUANCE absent", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t), appendErr: assert.AnError}
		j := registry.NewMemoryJournal()
		s := newRevoking(t, l, j)
		_, err := activate(ctx, s.r, recordFQDN, s.entry)
		require.ErrorIs(t, err, registry.ErrEntryIndeterminate)
		_, _, err = s.r.Retire(ctx, recordFQDN)
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, refused.From)
		_, err = j.Get(ctx, recordFQDN)
		require.NoError(t, err, "the row stays")
		_, err = activate(ctx, s.r, recordFQDN, s.entry)
		require.NoError(t, err, "the activation is still recoverable")
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		assertLogSize(t, l, 1)
	})
	t.Run("replay while the RETIREMENT is pending", func(t *testing.T) {
		l, s, j := pendingRetirement(t, false)
		_, pending, err := s.r.Retire(ctx, recordFQDN)
		require.NoError(t, err)
		assert.False(t, pending, "the replay appended it")
		_, err = j.Get(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrNoPendingEntry)
		assertLogSize(t, l, 2)
		assert.Len(t, entriesOf(t, l, dnsidlog.LogEventRetirement), 1)
	})
	t.Run("replay while the log still fails", func(t *testing.T) {
		l, s, _ := pendingRetirement(t, false)
		l.lookupErr = assert.AnError
		agent, pending, err := s.r.Retire(ctx, recordFQDN)
		require.NoError(t, err)
		assert.True(t, pending, "the marker stays")
		assert.Equal(t, dnsidlog.AgentStateRetired, agent.State)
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
	_, pending, err := s.r.Retire(ctx, recordFQDN)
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
