package registry

import (
	"bytes"
	"context"
	"encoding/json"
)

// memoryLog is a TransparencyLog over a slice.
type memoryLog struct{ entries [][]byte }

func (l *memoryLog) Prefix() string { return "https://agents.example.test/tlog" }
func (l *memoryLog) Scope() string  { return "public" }
func (l *memoryLog) Append(_ context.Context, entry []byte) (uint64, error) {
	l.entries = append(l.entries, bytes.Clone(entry))
	return uint64(len(l.entries) - 1), nil
}
func (l *memoryLog) Size(context.Context) (uint64, error) { return uint64(len(l.entries)), nil }
func (l *memoryLog) Find(_ context.Context, fqdn string, from uint64) ([]LoggedEntry, error) {
	var found []LoggedEntry
	for i := from; i < uint64(len(l.entries)); i++ {
		var named struct {
			FQDN string `json:"fqdn"`
		}
		if json.Unmarshal(l.entries[i], &named) == nil && named.FQDN == fqdn {
			found = append(found, LoggedEntry{Index: i, Entry: l.entries[i]})
		}
	}
	return found, nil
}

func (l *memoryLog) Checkpoint(context.Context) ([]byte, error) { return nil, nil }
func (l *memoryLog) PolicyDocument() []byte                     { return nil }
func (l *memoryLog) Close(context.Context) error                { return nil }
