// Package tlog is the server's transparency log: one C2SP tiled log per
// server, kept by tessera on the local filesystem under the data directory
// and signed by an Ed25519 log key that lives next to it.
//
// The package isolates tessera. Nothing in its exported API mentions a
// tessera type, so the HTTP read surface and the registry can serve and
// append to the log without knowing how it is stored.
package tlog

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/storage/posix"
)

// Layout under Config.Dir. The key sits beside the log directory, not inside
// it, so an operator can expose the log directory read-only without exposing
// the key.
const (
	keyFile = "log.key"
	logDir  = "log"
)

const (
	defaultCheckpointInterval = time.Second
	// minCheckpointInterval mirrors the floor tessera's posix driver enforces.
	minCheckpointInterval = 100 * time.Millisecond
	// Entries are rare, so batching is short: it trades a few milliseconds of
	// latency for one entry bundle write per batch.
	batchMaxSize = 256
	batchMaxAge  = 20 * time.Millisecond
	// minPollPeriod bounds how often Append re-reads the checkpoint while
	// waiting for one that covers its entry.
	minPollPeriod = 10 * time.Millisecond
	closeTimeout  = 10 * time.Second
)

// ErrNotFound is returned by the read methods when the log has no resource
// at the requested coordinates.
var ErrNotFound = errors.New("tlog: not found")

// privateScope matches the DNSid private log scope: "private-" followed by
// letters, digits and hyphens.
var privateScope = regexp.MustCompile(`^private-[A-Za-z0-9-]+$`)

// Config is what the operator decides about the log. Origin and Scope come
// from configuration; nothing here is tied to one operator.
type Config struct {
	// Dir is the directory for this log. The key is written to Dir/log.key
	// and the tiles, entry bundles and checkpoint under Dir/log.
	Dir string

	// Origin is the C2SP checkpoint origin and the name of the log key. For
	// a DNSid log it is derived from the log prefix URL with
	// OriginFromLogPrefix, for example "registry.test" or "log.example/log".
	Origin string

	// Scope is the DNSid log scope that goes into every lr reference:
	// "public", "testnet" or "private-<name>".
	Scope string

	// CheckpointInterval is how often a new checkpoint is published after
	// entries are integrated. Zero means one second; the floor is 100ms.
	CheckpointInterval time.Duration

	// Logger receives lifecycle messages. Nil means slog.Default().
	Logger *slog.Logger
}

func (c Config) validate() error {
	if c.Dir == "" {
		return errors.New("tlog: Dir is required")
	}
	if c.Origin == "" {
		return errors.New("tlog: Origin is required")
	}
	if strings.ContainsAny(c.Origin, "+ \n") {
		return fmt.Errorf("tlog: Origin %q must not contain '+', spaces or newlines", c.Origin)
	}
	switch {
	case c.Scope == "public", c.Scope == "testnet", privateScope.MatchString(c.Scope):
	case c.Scope == "":
		return errors.New("tlog: Scope is required")
	default:
		return fmt.Errorf("tlog: Scope %q must be public, testnet or private-<name>", c.Scope)
	}
	if c.CheckpointInterval != 0 && c.CheckpointInterval < minCheckpointInterval {
		return fmt.Errorf("tlog: CheckpointInterval %v is below the minimum %v", c.CheckpointInterval, minCheckpointInterval)
	}
	return nil
}

// Log is an open transparency log. It is safe for concurrent use. Close it
// when the server stops so the last checkpoint is published.
type Log struct {
	origin      string
	scope       string
	verifierKey string

	add        tessera.AddFn
	reader     tessera.LogReader
	pollPeriod time.Duration
	shutdown   func(context.Context) error
	cancel     context.CancelFunc
}

// Open creates the log under cfg.Dir on first use and reopens it afterwards.
// The log key is generated on first open and reused from then on. The
// context is used only while opening; the log's background work stops on
// Close.
func Open(ctx context.Context, cfg Config) (*Log, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	interval := cfg.CheckpointInterval
	if interval == 0 {
		interval = defaultCheckpointInterval
	}

	if err := os.MkdirAll(cfg.Dir, 0o755); err != nil {
		return nil, fmt.Errorf("tlog: creating %s: %w", cfg.Dir, err)
	}
	signer, created, err := loadOrCreateSigner(filepath.Join(cfg.Dir, keyFile), cfg.Origin)
	if err != nil {
		return nil, err
	}
	if created {
		logger.Info("generated log key", "origin", cfg.Origin, "file", filepath.Join(cfg.Dir, keyFile))
	}

	// Background goroutines (checkpoint publishing and garbage collection)
	// live until Close, not until the caller's context ends.
	bg, cancel := context.WithCancel(context.WithoutCancel(ctx))

	driver, err := posix.New(bg, posix.Config{Path: filepath.Join(cfg.Dir, logDir)})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("tlog: opening storage: %w", err)
	}
	opts := tessera.NewAppendOptions().
		WithCheckpointSigner(signer).
		WithCheckpointInterval(interval).
		WithBatching(batchMaxSize, batchMaxAge).
		WithShutdownTimeout(closeTimeout)
	appender, shutdown, reader, err := tessera.NewAppender(bg, driver, opts)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("tlog: opening log: %w", err)
	}

	return &Log{
		origin:      cfg.Origin,
		scope:       cfg.Scope,
		verifierKey: signer.verifierKey,
		add:         appender.Add,
		reader:      reader,
		pollPeriod:  max(interval/4, minPollPeriod),
		shutdown:    shutdown,
		cancel:      cancel,
	}, nil
}

// Origin is the checkpoint origin and log key name.
func (l *Log) Origin() string { return l.origin }

// Scope is the DNSid log scope for lr references.
func (l *Log) Scope() string { return l.scope }

// VerifierKey is the log's public key in signed-note form,
// "<origin>+<hash>+<base64>", the value a verifier puts on the policy's
// "log" line.
func (l *Log) VerifierKey() string { return l.verifierKey }

// Policy is the C2SP tlog-policy document a verifier needs to trust this
// log: its key and, as there are no witnesses yet, no quorum.
func (l *Log) Policy() []byte {
	return []byte("log " + l.verifierKey + "\nquorum none\n")
}

// Append adds one entry and returns its index. It returns once a published
// checkpoint covers the entry, so a caller can hand the index to a client
// that will verify inclusion straight away.
func (l *Log) Append(ctx context.Context, data []byte) (uint64, error) {
	idx, err := l.add(ctx, tessera.NewEntry(data))()
	if err != nil {
		return 0, fmt.Errorf("tlog: appending entry: %w", err)
	}
	if err := l.awaitPublished(ctx, idx.Index); err != nil {
		return 0, fmt.Errorf("tlog: waiting for checkpoint covering entry %d: %w", idx.Index, err)
	}
	return idx.Index, nil
}

// awaitPublished blocks until the published checkpoint's tree size exceeds
// index, polling at the log's poll period.
func (l *Log) awaitPublished(ctx context.Context, index uint64) error {
	ticker := time.NewTicker(l.pollPeriod)
	defer ticker.Stop()
	for {
		cp, err := l.reader.ReadCheckpoint(ctx)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return err
		default:
			size, err := checkpointSize(cp)
			if err != nil {
				return err
			}
			if size > index {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// checkpointSize reads the tree size from a checkpoint note without
// verifying it: the second line of the body, after the origin.
func checkpointSize(cp []byte) (uint64, error) {
	lines := strings.SplitN(string(cp), "\n", 3)
	if len(lines) < 3 {
		return 0, errors.New("malformed checkpoint")
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("malformed checkpoint size %q", lines[1])
	}
	return size, nil
}

// Checkpoint returns the latest published checkpoint: a signed note whose
// body is the origin, the tree size and the base64 root hash.
func (l *Log) Checkpoint(ctx context.Context) ([]byte, error) {
	cp, err := l.reader.ReadCheckpoint(ctx)
	if err != nil {
		return nil, notFoundOr("checkpoint", err)
	}
	return cp, nil
}

// Tile returns the hash tile at level and index as the C2SP tlog-tiles
// "tile/{L}/{N}" resource. width is the partial tile width from the path's
// ".p/{W}" suffix, or 0 for a full tile. A request for a partial tile that
// has since been completed returns the full tile.
func (l *Log) Tile(ctx context.Context, level, index uint64, width uint8) ([]byte, error) {
	t, err := l.reader.ReadTile(ctx, level, index, width)
	if err != nil {
		return nil, notFoundOr(fmt.Sprintf("tile %d/%d", level, index), err)
	}
	return t, nil
}

// EntriesTile returns the entry bundle at index as the C2SP tlog-tiles
// "tile/entries/{N}" resource: each entry as a 16-bit big-endian length
// followed by its bytes. width is as for Tile.
func (l *Log) EntriesTile(ctx context.Context, index uint64, width uint8) ([]byte, error) {
	b, err := l.reader.ReadEntryBundle(ctx, index, width)
	if err != nil {
		return nil, notFoundOr(fmt.Sprintf("entries tile %d", index), err)
	}
	return b, nil
}

// Close publishes a checkpoint covering every appended entry and stops the
// log's background work.
func (l *Log) Close() error {
	defer l.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	if err := l.shutdown(ctx); err != nil {
		return fmt.Errorf("tlog: closing log: %w", err)
	}
	return nil
}

func notFoundOr(what string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrNotFound, what)
	}
	return fmt.Errorf("tlog: reading %s: %w", what, err)
}
