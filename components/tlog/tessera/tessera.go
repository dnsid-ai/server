// Package tessera is the tessera plugin of the transparency log: one log
// per server on tessera's posix driver under the data directory, its
// checkpoint signed by the log key and cosigned by the witness key when
// it is read. It is the only package that drives tessera; server reads
// it through its own interface.
package tessera

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/api"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/storage/posix"
	"golang.org/x/mod/sumdb/note"

	"github.com/dnsid-ai/server/components/tlog"
)

// Concurrent appends share a batch of up to batchMaxSize, flushed after
// batchMaxAge. Checkpoints at the posix driver's minimum interval let
// Append return promptly, and a republish each minute keeps an idle log's
// checkpoint signature recent.
const (
	batchMaxSize                = 256
	batchMaxAge                 = 10 * time.Millisecond
	checkpointInterval          = 100 * time.Millisecond
	checkpointRepublishInterval = time.Minute
	checkpointPoll              = 25 * time.Millisecond
)

// Config is the tessera block of the transparency log part in the
// configuration file (ADR 0003). The composition root decodes the block
// into it and builds Options from it.
type Config struct {
	// Dir is the log's directory. Empty means a directory named by the
	// composition root under the data directory.
	Dir string `yaml:"dir"`
	// Key is the log key file. Empty means a file named by the
	// composition root under the data directory.
	Key string `yaml:"key"`
	// WitnessKey is the witness key file, with the same default.
	WitnessKey string `yaml:"witness_key"`
	// Scope is the scope every record's lr names the log under: public,
	// testnet or private-<name>. Empty means tlog.DefaultScope.
	Scope string `yaml:"scope"`
}

// Options configures Open.
type Options struct {
	// Dir is the directory the posix driver keeps the log in.
	Dir string
	// Prefix is the log's URL, the external URL plus registry.LogPath, as
	// every record's lr names it.
	Prefix string
	// Scope is the reference's scope: public, testnet or private-<name>.
	// Empty means tlog.DefaultScope.
	Scope string
	// LogKeyFile holds the log key as note signing key text, written on
	// first open. Empty generates a key for this process alone.
	LogKeyFile string
	// WitnessKeyFile is the same for the witness key.
	WitnessKeyFile string
	// Now is the clock the witness cosignature's timestamp comes from. Nil
	// means time.Now.
	Now func() time.Time
}

// Log is one transparency log on tessera. It implements
// registry.TransparencyLog.
type Log struct {
	origin, prefix, scope string
	keys                  *tlog.Keys

	appender *tessera.Appender
	reader   tessera.LogReader
	awaiter  *tessera.PublicationAwaiter
	shutdown func(context.Context) error
	cancel   context.CancelFunc
	signer   *closingSigner
	logger   *slog.Logger
	ctx      context.Context
	mu       sync.Mutex
	pending  map[[32]byte]*appendResult
	scanMu   sync.Mutex
	indexed  uint64
	indexes  map[[32]byte]uint64
	closed   bool
	workers  sync.WaitGroup
}

type appendResult struct {
	entry []byte
	done  chan struct{}
	index uint64
	err   error
}

// errClosed is the log key's answer to a checkpoint signed after Close.
var errClosed = errors.New("tlog: the log is closed")

// closingSigner is the log key's signer, refusing once the log is closed.
// Tessera's checkpoint publisher outlives Close, and a checkpoint it wrote
// then would land in a directory its owner may be removing.
type closingSigner struct {
	note.Signer
	closed atomic.Bool
}

func (s *closingSigner) Sign(msg []byte) ([]byte, error) {
	if s.closed.Load() {
		return nil, errClosed
	}
	return s.Signer.Sign(msg)
}

// Open opens the log in opts.Dir, creating it when the directory is
// empty, and loads or generates its keys; it runs until Close, whatever
// happens to ctx. It returns an error for a prefix or scope dnsid-go's
// Reference.Validate would refuse, and for a key file named for another
// origin, naming both, so a changed external URL fails the start rather
// than serving a log no verifier accepts.
func Open(ctx context.Context, opts Options) (*Log, error) {
	origin, scope, err := tlog.Origin(opts.Prefix, opts.Scope)
	if err != nil {
		return nil, err
	}
	keys, err := tlog.OpenKeys(origin, opts.LogKeyFile, opts.WitnessKeyFile, opts.Now)
	if err != nil {
		return nil, err
	}

	// The lifecycle context is the log's own, not ctx: tessera must be
	// shut down before its context is cancelled, and Close does both.
	lifecycleCtx, cancel := context.WithCancel(context.Background())
	driver, err := posix.New(lifecycleCtx, posix.Config{Path: opts.Dir})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("tlog: opening %s: %w", opts.Dir, err)
	}
	signer := &closingSigner{Signer: keys.LogSigner()}
	appendOpts := tessera.NewAppendOptions().
		WithCheckpointSigner(signer).
		WithBatching(batchMaxSize, batchMaxAge).
		WithCheckpointInterval(checkpointInterval).
		WithCheckpointRepublishInterval(checkpointRepublishInterval)
	appender, shutdown, reader, err := tessera.NewAppender(lifecycleCtx, driver, appendOpts)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("tlog: opening %s: %w", opts.Dir, err)
	}
	return &Log{
		logger:   slog.Default(),
		ctx:      lifecycleCtx,
		pending:  make(map[[32]byte]*appendResult),
		indexes:  make(map[[32]byte]uint64),
		origin:   origin,
		prefix:   opts.Prefix,
		scope:    scope,
		keys:     keys,
		appender: appender,
		reader:   reader,
		awaiter:  tessera.NewPublicationAwaiter(lifecycleCtx, reader.ReadCheckpoint, checkpointPoll),
		shutdown: shutdown,
		cancel:   cancel,
		signer:   signer,
	}, nil
}

// ApplyLogger sets the log's logger, slog.Default until it is called.
// Call it before the log is used.
func (l *Log) ApplyLogger(logger *slog.Logger) { l.logger = logger }

// Close shuts tessera down, waiting for queued entries within ctx, then
// stops the log key signing and cancels the log's context.
func (l *Log) Close(ctx context.Context) error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	err := l.shutdown(ctx)
	l.signer.closed.Store(true)
	l.cancel()
	l.workers.Wait()
	if err != nil {
		return fmt.Errorf("tlog: closing: %w", err)
	}
	return nil
}

// Origin is the checkpoint origin, the prefix's host and path.
func (l *Log) Origin() string { return l.origin }

// Prefix is the log's URL as the record's lr names it.
func (l *Log) Prefix() string { return l.prefix }

// Scope is the reference's scope.
func (l *Log) Scope() string { return l.scope }

// LogKey is the log key's note verifier key, as the policy document
// lists it.
func (l *Log) LogKey() string { return l.keys.LogKey() }

// WitnessKey is the witness key's cosignature/v1 verifier key, as the
// policy document lists it.
func (l *Log) WitnessKey() string { return l.keys.WitnessKey() }

// PolicyDocument is the tlog-policy document a verifier builds its
// policy from.
func (l *Log) PolicyDocument() []byte { return l.keys.PolicyDocument() }

// ReadTile returns the hash tile at level and index as tessera wrote it,
// width wide when not zero, or os.ErrNotExist when there is none.
func (l *Log) ReadTile(ctx context.Context, level, index uint64, width uint8) ([]byte, error) {
	return l.reader.ReadTile(ctx, level, index, width)
}

// ReadEntryBundle returns the entry bundle at index as tessera wrote it,
// width wide when not zero, or os.ErrNotExist when there is none.
func (l *Log) ReadEntryBundle(ctx context.Context, index uint64, width uint8) ([]byte, error) {
	return l.reader.ReadEntryBundle(ctx, index, width)
}

// Checkpoint returns the current checkpoint, signed by the log key and
// cosigned by the witness key with the time of the read. The cosignature
// goes over the bytes tessera published once their log signature has
// been checked, and tessera's own file is never rewritten.
func (l *Log) Checkpoint(ctx context.Context) ([]byte, error) {
	raw, err := l.reader.ReadCheckpoint(ctx)
	if err != nil {
		return nil, fmt.Errorf("tlog: reading the checkpoint: %w", err)
	}
	return l.keys.Cosign(raw)
}

// Append recovers or appends entry's exact bytes, returning only after
// checkpoint publication; ctx cancels the wait, not the append.
func (l *Log) Append(ctx context.Context, entry []byte) (uint64, error) {
	if len(entry) == 0 {
		return 0, errors.New("tlog: an entry must not be empty")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	h := sha256.Sum256(entry)
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return 0, errors.New("tlog: log is closed")
	}
	job := l.pending[h]
	if job != nil && !bytes.Equal(job.entry, entry) {
		l.mu.Unlock()
		return 0, errors.New("tlog: entry hash collision")
	}
	if job == nil {
		job = &appendResult{entry: bytes.Clone(entry), done: make(chan struct{})}
		l.pending[h] = job
		l.workers.Add(1)
		go l.appendOnce(h, job)
	}
	l.mu.Unlock()
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-job.done:
		return job.index, job.err
	}
}

// appendOnce owns the attempt until publication, even if every waiter leaves.
func (l *Log) appendOnce(h [32]byte, job *appendResult) {
	defer l.workers.Done()
	defer close(job.done)
	index, found, err := l.findExact(l.ctx, job.entry)
	if err != nil {
		job.err = fmt.Errorf("tlog: recovering exact bytes: %w", err)
		l.mu.Lock()
		delete(l.pending, h)
		l.mu.Unlock()
		return
	}
	future := func() (tessera.Index, error) { return tessera.Index{Index: index}, nil }
	if !found {
		future = l.appender.Add(l.ctx, tessera.NewEntry(job.entry))
	}
	added, _, err := l.awaiter.Await(l.ctx, future)
	job.index = added.Index
	if err != nil {
		// An uncertain append must not be retried while this process is live.
		job.err = fmt.Errorf("tlog: appending (restart to recover): %w", err)
		return
	}
	l.mu.Lock()
	delete(l.pending, h)
	l.mu.Unlock()
}

// findExact indexes newly integrated bytes, including unpublished entries.
// shortcut: local dedup uses RAM per leaf, use a disk index for large local logs.
func (l *Log) findExact(ctx context.Context, entry []byte) (uint64, bool, error) {
	l.scanMu.Lock()
	defer l.scanMu.Unlock()
	size, err := l.reader.NextIndex(ctx)
	if err != nil {
		return 0, false, err
	}
	if size < l.indexed {
		return 0, false, errors.New("tlog: integrated size regressed")
	}
	for bundle := range layout.Range(l.indexed, size, size) {
		raw, err := l.reader.ReadEntryBundle(ctx, bundle.Index, bundle.Partial)
		if err != nil {
			return 0, false, err
		}
		var entries api.EntryBundle
		if err := entries.UnmarshalText(raw); err != nil {
			return 0, false, err
		}
		for i, raw := range entries.Entries {
			index := bundle.Index*layout.EntryBundleWidth + uint64(i)
			h := sha256.Sum256(raw)
			if previous, exists := l.indexes[h]; exists && previous != index {
				stored, err := l.readEntry(ctx, previous, size)
				if err != nil {
					return 0, false, err
				}
				if !bytes.Equal(stored, raw) {
					return 0, false, errors.New("tlog: entry hash collision")
				}
			} else if !exists {
				l.indexes[h] = index
			}
		}
	}
	l.indexed = size
	index, found := l.indexes[sha256.Sum256(entry)]
	if found {
		raw, err := l.readEntry(ctx, index, size)
		if err != nil {
			return 0, false, err
		}
		if !bytes.Equal(raw, entry) {
			return 0, false, errors.New("tlog: entry hash collision")
		}
	}
	return index, found, nil
}

// ReadEntry reads index directly from the bundle covered by the checkpoint.
func (l *Log) ReadEntry(ctx context.Context, index uint64) ([]byte, error) {
	raw, err := l.Checkpoint(ctx)
	if err != nil {
		return nil, err
	}
	policy, err := c2sptlog.ParsePolicy(l.PolicyDocument())
	if err != nil {
		return nil, err
	}
	verified, err := policy.VerifyCheckpoint(c2sptlog.Reference{Scope: l.scope, LogPrefix: l.prefix}, raw)
	if err != nil {
		return nil, err
	}
	cp := verified.Checkpoint
	if index >= cp.Size {
		return nil, os.ErrNotExist
	}
	return l.readEntry(ctx, index, cp.Size)
}

func (l *Log) readEntry(ctx context.Context, index, size uint64) ([]byte, error) {
	bundle := index / layout.EntryBundleWidth
	raw, err := l.reader.ReadEntryBundle(ctx, bundle, layout.PartialTileSize(0, bundle, size))
	if err != nil {
		return nil, err
	}
	var entries api.EntryBundle
	if err := entries.UnmarshalText(raw); err != nil {
		return nil, err
	}
	offset := index % layout.EntryBundleWidth
	if offset >= uint64(len(entries.Entries)) {
		return nil, errors.New("tlog: entry bundle is shorter than its checkpoint")
	}
	return bytes.Clone(entries.Entries[offset]), nil
}

// Size returns the number of entries tessera has written to the log,
// including any no checkpoint covers yet: one read of its tree state.
func (l *Log) Size(ctx context.Context) (uint64, error) {
	size, err := l.reader.NextIndex(ctx)
	if err != nil {
		return 0, fmt.Errorf("tlog: reading the log's size: %w", err)
	}
	return size, nil
}

// Entry is one entry of the log at its index: the same unnamed struct as
// registry.LoggedEntry, declared here so this package imports nothing of
// registry.
type Entry = struct {
	Index uint64
	Entry []byte
}

// Find returns the entries at or after index from, below Size, whose
// JSON fqdn member names fqdn, compared without case as dnsid-go's
// scanner does, in log order. An entry that is not a JSON object with an
// fqdn is skipped. Tessera writes a bundle before it counts its entries,
// so every entry below Size is readable; Find then waits, as Append
// does, for a checkpoint that commits to the last one it returns.
func (l *Log) Find(ctx context.Context, fqdn string, from uint64) ([]Entry, error) {
	size, err := l.Size(ctx)
	if err != nil {
		return nil, err
	}
	var found []Entry
	for bundle := range layout.Range(from, size, size) {
		raw, err := l.reader.ReadEntryBundle(ctx, bundle.Index, bundle.Partial)
		if err != nil {
			return nil, fmt.Errorf("tlog: reading entry bundle %d: %w", bundle.Index, err)
		}
		var entries api.EntryBundle
		if err := entries.UnmarshalText(raw); err != nil {
			return nil, fmt.Errorf("tlog: entry bundle %d: %w", bundle.Index, err)
		}
		for i, raw := range entries.Entries {
			index := bundle.Index*layout.EntryBundleWidth + uint64(i)
			if index < from || index >= size {
				continue
			}
			var named struct {
				FQDN string `json:"fqdn"`
			}
			if json.Unmarshal(raw, &named) != nil || !strings.EqualFold(named.FQDN, fqdn) {
				continue
			}
			found = append(found, Entry{Index: index, Entry: bytes.Clone(raw)})
		}
	}
	if len(found) > 0 {
		last := found[len(found)-1].Index
		if _, _, err := l.awaiter.Await(ctx, func() (tessera.Index, error) { return tessera.Index{Index: last}, nil }); err != nil {
			return nil, fmt.Errorf("tlog: waiting for a checkpoint covering index %d: %w", last, err)
		}
	}
	return found, nil
}
