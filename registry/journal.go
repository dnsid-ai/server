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
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ErrPendingEntryExists reports a Put at a sequence the agent's queue
// already holds.
var ErrPendingEntryExists = errors.New("registry: the agent already has a pending log entry at that sequence")

// ErrNoPendingEntry reports a RecordAttempt for an entry the journal does
// not hold.
var ErrNoPendingEntry = errors.New("registry: the agent has no pending log entry at that sequence")

// PendingEntry is a log entry the registry has taken and not finished:
// the exact bytes, so a retry or a restart can look for them in the log
// or append them again.
type PendingEntry struct {
	// FQDN is the agent whose stream the entry is in.
	FQDN string
	// Sequence is the entry's seq: 0 for the ISSUANCE, then one more than
	// its predecessor's.
	Sequence uint64
	// Type is the entry's lifecycle event type.
	Type dnsidlog.LogEventType
	// Entry is the exact bytes to append.
	Entry []byte
	// FromSize is a log size read before the entry was handed to the log:
	// the lookup starts there.
	FromSize uint64
	// MarkedAt is when the entry was journaled.
	MarkedAt time.Time
	// Attempts counts the failed attempts to finish the entry, a failed
	// DNS write counted on the last row.
	Attempts int
	// LastError is the last failure's message, empty before one.
	LastError string
}

func (e *PendingEntry) clone() *PendingEntry {
	c := *e
	c.Entry = bytes.Clone(e.Entry)
	return &c
}

// Journal is the pending-entry journal: an ordered queue of log entries
// per agent, each chained to the one before it, kept from the journal
// write until the store holds both the entry's move and its head. It is
// apart from Store so the store stays domain-only, and no transaction
// spans its calls.
// registry/journal is the file the server keeps under the data directory, and
// NewMemoryJournal the default.
type Journal interface {
	// Put adds e at its sequence, or returns ErrPendingEntryExists when
	// the agent has an entry there.
	Put(ctx context.Context, e *PendingEntry) error
	// Pending returns the agent's queue in sequence order, empty when
	// there is none.
	Pending(ctx context.Context, fqdn string) ([]*PendingEntry, error)
	// List returns every pending entry, ordered by FQDN, then sequence.
	List(ctx context.Context) ([]*PendingEntry, error)
	// RecordAttempt counts a failure against one entry and keeps cause's
	// message, or returns ErrNoPendingEntry.
	RecordAttempt(ctx context.Context, fqdn string, seq uint64, cause error) error
	// Complete removes one entry, finished at index, and raises the
	// highest finished index to index in the same write; no row is not an
	// error.
	Complete(ctx context.Context, fqdn string, seq, index uint64) error
	// HighestIndex returns the highest index Complete recorded, with ok
	// false when it never ran.
	HighestIndex(ctx context.Context) (index uint64, ok bool, err error)
}

// MemoryJournal is a Journal held in memory, lost at exit: the default
// for tests and the local profile, whose log is lost at exit too.
type MemoryJournal struct {
	mu         sync.Mutex
	entries    map[string][]*PendingEntry
	highest    uint64
	hasHighest bool
}

// NewMemoryJournal returns an empty MemoryJournal.
func NewMemoryJournal() *MemoryJournal {
	return &MemoryJournal{entries: map[string][]*PendingEntry{}}
}

func (j *MemoryJournal) find(fqdn string, seq uint64) int {
	return slices.IndexFunc(j.entries[fqdn], func(e *PendingEntry) bool { return e.Sequence == seq })
}

// Put implements Journal.
func (j *MemoryJournal) Put(_ context.Context, e *PendingEntry) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.find(e.FQDN, e.Sequence) >= 0 {
		return ErrPendingEntryExists
	}
	queue := append(j.entries[e.FQDN], e.clone())
	slices.SortFunc(queue, func(a, b *PendingEntry) int { return cmp.Compare(a.Sequence, b.Sequence) })
	j.entries[e.FQDN] = queue
	return nil
}

// Pending implements Journal.
func (j *MemoryJournal) Pending(_ context.Context, fqdn string) ([]*PendingEntry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	queue := make([]*PendingEntry, 0, len(j.entries[fqdn]))
	for _, e := range j.entries[fqdn] {
		queue = append(queue, e.clone())
	}
	return queue, nil
}

// List implements Journal.
func (j *MemoryJournal) List(context.Context) ([]*PendingEntry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	var list []*PendingEntry
	for _, fqdn := range slices.Sorted(maps.Keys(j.entries)) {
		for _, e := range j.entries[fqdn] {
			list = append(list, e.clone())
		}
	}
	return list, nil
}

// RecordAttempt implements Journal.
func (j *MemoryJournal) RecordAttempt(_ context.Context, fqdn string, seq uint64, cause error) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	i := j.find(fqdn, seq)
	if i < 0 {
		return ErrNoPendingEntry
	}
	e := j.entries[fqdn][i]
	e.Attempts++
	e.LastError = cmp.Or(errorText(cause), "unknown error")
	return nil
}

// Complete implements Journal.
func (j *MemoryJournal) Complete(_ context.Context, fqdn string, seq, index uint64) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if i := j.find(fqdn, seq); i >= 0 {
		j.entries[fqdn] = slices.Delete(j.entries[fqdn], i, i+1)
		if len(j.entries[fqdn]) == 0 {
			delete(j.entries, fqdn)
		}
	}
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
