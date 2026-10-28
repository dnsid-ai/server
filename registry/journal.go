package registry

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ErrPendingEntryExists reports a Put for an agent that already has a
// pending entry: a stream has at most one unfinished entry.
var ErrPendingEntryExists = errors.New("registry: the agent already has a pending log entry")

// ErrNoPendingEntry reports a Get or a RecordAttempt for an agent with no
// pending entry.
var ErrNoPendingEntry = errors.New("registry: the agent has no pending log entry")

// PendingEntry is a log entry the registry has decided to append and has
// not finished: the exact bytes, so a retry or a restart can look for
// them in the log or append them again.
type PendingEntry struct {
	// FQDN is the agent whose stream the entry is in.
	FQDN string
	// Type is the entry's lifecycle event type.
	Type dnsidlog.LogEventType
	// Entry is the exact bytes to append.
	Entry []byte
	// FromSize is a log size read before the entry was handed to the log:
	// the lookup starts there.
	FromSize uint64
	// MarkedAt is when the entry was journaled.
	MarkedAt time.Time
	// Attempts counts the lookups or appends that failed.
	Attempts int
	// LastError is the last failure's message, empty before one.
	LastError string
}

func (e *PendingEntry) clone() *PendingEntry {
	c := *e
	c.Entry = bytes.Clone(e.Entry)
	return &c
}

// Journal is the pending-entry journal: where the registry keeps each log
// entry from before it is marked in the store until it is finished. It is
// apart from Store so the store stays domain-only, and no transaction
// spans its calls. registry/journal is the file the server keeps beside
// the store, and NewMemoryJournal the default.
type Journal interface {
	// Put adds e, or returns ErrPendingEntryExists when the agent has one.
	Put(ctx context.Context, e *PendingEntry) error
	// Get returns the agent's pending entry, or ErrNoPendingEntry.
	Get(ctx context.Context, fqdn string) (*PendingEntry, error)
	// List returns every pending entry, ordered by FQDN.
	List(ctx context.Context) ([]*PendingEntry, error)
	// Delete removes the agent's pending entry; none is not an error.
	Delete(ctx context.Context, fqdn string) error
	// RecordAttempt counts a failure against the agent's pending entry and
	// keeps cause's message, or returns ErrNoPendingEntry.
	RecordAttempt(ctx context.Context, fqdn string, cause error) error
	// Complete removes the agent's pending entry, finished at index, and
	// raises the highest finished index to index in the same write; no
	// row is not an error.
	Complete(ctx context.Context, fqdn string, index uint64) error
	// HighestIndex returns the highest index Complete recorded, with ok
	// false when it never ran.
	HighestIndex(ctx context.Context) (index uint64, ok bool, err error)
}

// MemoryJournal is a Journal held in memory, lost at exit: the default
// for tests and the local profile, whose log is lost at exit too.
type MemoryJournal struct {
	mu         sync.Mutex
	entries    map[string]*PendingEntry
	highest    uint64
	hasHighest bool
}

// NewMemoryJournal returns an empty MemoryJournal.
func NewMemoryJournal() *MemoryJournal {
	return &MemoryJournal{entries: map[string]*PendingEntry{}}
}

// Put implements Journal.
func (j *MemoryJournal) Put(_ context.Context, e *PendingEntry) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, ok := j.entries[e.FQDN]; ok {
		return ErrPendingEntryExists
	}
	j.entries[e.FQDN] = e.clone()
	return nil
}

// Get implements Journal.
func (j *MemoryJournal) Get(_ context.Context, fqdn string) (*PendingEntry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	e, ok := j.entries[fqdn]
	if !ok {
		return nil, ErrNoPendingEntry
	}
	return e.clone(), nil
}

// List implements Journal.
func (j *MemoryJournal) List(context.Context) ([]*PendingEntry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	list := make([]*PendingEntry, 0, len(j.entries))
	for _, fqdn := range slices.Sorted(maps.Keys(j.entries)) {
		list = append(list, j.entries[fqdn].clone())
	}
	return list, nil
}

// Delete implements Journal.
func (j *MemoryJournal) Delete(_ context.Context, fqdn string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.entries, fqdn)
	return nil
}

// RecordAttempt implements Journal.
func (j *MemoryJournal) RecordAttempt(_ context.Context, fqdn string, cause error) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	e, ok := j.entries[fqdn]
	if !ok {
		return ErrNoPendingEntry
	}
	e.Attempts++
	e.LastError = cmp.Or(errorText(cause), "unknown error")
	return nil
}

// Complete implements Journal.
func (j *MemoryJournal) Complete(_ context.Context, fqdn string, index uint64) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.entries, fqdn)
	if !j.hasHighest || index > j.highest {
		j.highest, j.hasHighest = index, true
	}
	return nil
}

// HighestIndex implements Journal.
func (j *MemoryJournal) HighestIndex(context.Context) (uint64, bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.highest, j.hasHighest, nil
}

// errorText is err's message, empty for nil.
func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
