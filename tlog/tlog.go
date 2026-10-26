// Package tlog is the transparency log: tessera on posix storage under
// the data directory, one log per server, its checkpoint signed by a log
// key generated on first start and cosigned by the log's own witness key
// when it is read. It is the only package that imports tessera.
package tlog

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	formatlog "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/storage/posix"
	"golang.org/x/mod/sumdb/note"
)

// The appender's timing. One entry per batch with a short age sequences an
// entry as soon as it arrives, checkpoints at the posix driver's minimum
// interval let Append return promptly, and a republish each minute keeps
// an idle log's checkpoint signature recent.
const (
	batchMaxAge                 = 100 * time.Millisecond
	checkpointInterval          = 100 * time.Millisecond
	checkpointRepublishInterval = time.Minute
	checkpointPoll              = 25 * time.Millisecond
)

// DefaultScope is the scope of a log whose options name none: a relying
// party verifies a public log with its default trust rules.
const DefaultScope = "public"

// witnessLabel names the witness in the policy document. It is a label
// the quorum line refers to; the key carries its own name.
const witnessLabel = "self"

// Options configures Open.
type Options struct {
	// Dir is the directory the posix driver keeps the log in.
	Dir string
	// Prefix is the log's URL, the external URL plus registry.LogPath, as
	// every record's lr names it.
	Prefix string
	// Scope is the reference's scope: public, testnet or private-<name>.
	// Empty means DefaultScope.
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

// Log is one transparency log. A checkpoint it hands out is signed by
// the log key and cosigned by the witness key, so a verifier that
// requires an accepted checkpoint timestamp has one.
type Log struct {
	origin, prefix, scope string
	logVerifier           note.Verifier
	logKey, witnessKey    string
	witness               *cosigner
	policy                []byte

	appender *tessera.Appender
	reader   tessera.LogReader
	awaiter  *tessera.PublicationAwaiter
	shutdown func(context.Context) error
	cancel   context.CancelFunc
}

// TesseraConfig is the tessera block of the log part in the
// configuration file (ADR 0003): tessera on its posix driver. The
// composition root decodes the block into it and builds Options from it.
type TesseraConfig struct {
	// Dir is the log's directory. Empty means a directory named by the
	// composition root under the data directory.
	Dir string `yaml:"dir"`
	// Key is the log key file. Empty means a file named by the
	// composition root under the data directory.
	Key string `yaml:"key"`
	// WitnessKey is the witness key file, with the same default.
	WitnessKey string `yaml:"witness_key"`
	// Scope is the scope every record's lr names the log under: public,
	// testnet or private-<name>. Empty means DefaultScope.
	Scope string `yaml:"scope"`
}

// Open opens the log in opts.Dir, creating it when the directory is
// empty, and loads or generates its keys; it runs until Close, whatever
// happens to ctx. It returns an error for a prefix or scope dnsid-go's
// Reference.Validate would refuse, and for a key file named for another
// origin, naming both, so a changed external URL fails the start rather
// than serving a log no verifier accepts.
func Open(ctx context.Context, opts Options) (*Log, error) {
	scope := cmp.Or(opts.Scope, DefaultScope)
	ref := c2sptlog.Reference{Scope: scope, LogPrefix: opts.Prefix, StreamID: "-"}
	if err := ref.Validate(); err != nil {
		return nil, fmt.Errorf("tlog: prefix %q with scope %q: %w", opts.Prefix, scope, err)
	}
	origin, err := ref.Origin()
	if err != nil {
		return nil, fmt.Errorf("tlog: prefix %q: %w", opts.Prefix, err)
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	logKey, err := loadKey(opts.LogKeyFile, origin)
	if err != nil {
		return nil, fmt.Errorf("tlog: log key: %w", err)
	}
	logSigner, err := note.NewSigner(logKey)
	if err != nil {
		return nil, fmt.Errorf("tlog: log key: %w", err)
	}
	if logSigner.Name() != origin {
		return nil, fmt.Errorf("tlog: log key %s is named for the origin %q, but the external URL gives %q", opts.LogKeyFile, logSigner.Name(), origin)
	}
	logVKey, err := verifierKey(logKey)
	if err != nil {
		return nil, fmt.Errorf("tlog: log key: %w", err)
	}
	logVerifier, err := note.NewVerifier(logVKey)
	if err != nil {
		return nil, fmt.Errorf("tlog: log key: %w", err)
	}

	witnessName := "witness." + origin
	witnessKey, err := loadKey(opts.WitnessKeyFile, witnessName)
	if err != nil {
		return nil, fmt.Errorf("tlog: witness key: %w", err)
	}
	witness, err := newCosigner(witnessKey, now)
	if err != nil {
		return nil, fmt.Errorf("tlog: witness key: %w", err)
	}
	if witness.Name() != witnessName {
		return nil, fmt.Errorf("tlog: witness key %s is named %q, but the external URL gives %q", opts.WitnessKeyFile, witness.Name(), witnessName)
	}

	// The lifecycle context is the log's own: tessera must be shut down
	// before its context is cancelled, and Close does both in that order.
	lifecycle, cancel := context.WithCancel(context.WithoutCancel(ctx))
	driver, err := posix.New(lifecycle, posix.Config{Path: opts.Dir})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("tlog: opening %s: %w", opts.Dir, err)
	}
	appendOpts := tessera.NewAppendOptions().
		WithCheckpointSigner(logSigner).
		WithBatching(1, batchMaxAge).
		WithCheckpointInterval(checkpointInterval).
		WithCheckpointRepublishInterval(checkpointRepublishInterval)
	appender, shutdown, reader, err := tessera.NewAppender(lifecycle, driver, appendOpts)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("tlog: opening %s: %w", opts.Dir, err)
	}
	return &Log{
		origin:      origin,
		prefix:      opts.Prefix,
		scope:       scope,
		logVerifier: logVerifier,
		logKey:      logVKey,
		witnessKey:  witness.verifierKey,
		witness:     witness,
		policy:      []byte("log " + logVKey + "\nwitness " + witnessLabel + " " + witness.verifierKey + "\nquorum " + witnessLabel + "\n"),
		appender:    appender,
		reader:      reader,
		awaiter:     tessera.NewPublicationAwaiter(lifecycle, reader.ReadCheckpoint, checkpointPoll),
		shutdown:    shutdown,
		cancel:      cancel,
	}, nil
}

// Close shuts tessera down, waiting for queued entries within ctx, then
// cancels the log's context.
func (l *Log) Close(ctx context.Context) error {
	err := l.shutdown(ctx)
	l.cancel()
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
func (l *Log) LogKey() string { return l.logKey }

// WitnessKey is the witness key's cosignature/v1 verifier key, as the
// policy document lists it.
func (l *Log) WitnessKey() string { return l.witnessKey }

// PolicyDocument is the tlog-policy document a verifier builds its
// policy from: the log key, the witness key and a quorum of that one
// witness.
func (l *Log) PolicyDocument() []byte { return append([]byte(nil), l.policy...) }

// Reader reads the tiles and entry bundles tessera wrote.
func (l *Log) Reader() tessera.LogReader { return l.reader }

// Checkpoint returns the current checkpoint, signed by the log key and
// cosigned by the witness key with the time of the read. The cosignature
// goes over the bytes tessera published once their log signature has
// been checked, and tessera's own file is never rewritten.
func (l *Log) Checkpoint(ctx context.Context) ([]byte, error) {
	raw, err := l.reader.ReadCheckpoint(ctx)
	if err != nil {
		return nil, fmt.Errorf("tlog: reading the checkpoint: %w", err)
	}
	_, _, n, err := formatlog.ParseCheckpoint(raw, l.origin, l.logVerifier)
	if err != nil {
		return nil, fmt.Errorf("tlog: the published checkpoint is not signed by the log key: %w", err)
	}
	signed, err := note.Sign(n, l.witness)
	if err != nil {
		return nil, fmt.Errorf("tlog: cosigning the checkpoint: %w", err)
	}
	return signed, nil
}

// Append adds entry to the log and returns its index once a published
// checkpoint commits to it, so a caller can answer knowing the entry is
// in the log. It returns ctx's error when ctx ends first.
func (l *Log) Append(ctx context.Context, entry []byte) (uint64, error) {
	if len(entry) == 0 {
		return 0, errors.New("tlog: an entry must not be empty")
	}
	index, _, err := l.awaiter.Await(ctx, l.appender.Add(ctx, tessera.NewEntry(entry)))
	if err != nil {
		return 0, fmt.Errorf("tlog: appending: %w", err)
	}
	return index.Index, nil
}
