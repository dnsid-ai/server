package registry

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

// MemoryStore is the Store of the local profile: every agent kept in
// memory, gone when the process exits. The zero value is ready to use and
// safe for concurrent use. It is not a test double; storetest proves it
// behaves like the SQLite store.
type MemoryStore struct {
	mu     sync.Mutex
	agents map[string]Agent
}

var _ Store = (*MemoryStore)(nil)

// CreateAgent implements Store.
func (s *MemoryStore) CreateAgent(ctx context.Context, a *Agent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().CreateAgent(ctx, a)
}

// Agent implements Store.
func (s *MemoryStore) Agent(ctx context.Context, fqdn string) (*Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().Agent(ctx, fqdn)
}

// UpdateAgent implements Store.
func (s *MemoryStore) UpdateAgent(ctx context.Context, a *Agent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().UpdateAgent(ctx, a)
}

// ListAgents implements Store.
func (s *MemoryStore) ListAgents(ctx context.Context) ([]*Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().ListAgents(ctx)
}

// InTransaction implements Store. The mutex is held for the whole of fn,
// which serialises transactions and keeps every other call out. If fn
// fails, or panics, the agents are put back as they were.
func (s *MemoryStore) InTransaction(ctx context.Context, fn func(tx Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot := maps.Clone(s.agents)
	committed := false
	defer func() {
		if !committed {
			s.agents = snapshot
		}
	}()
	if err := fn(s.view()); err != nil {
		return err
	}
	committed = true
	return nil
}

// view returns the Tx over the agents. The caller holds the mutex.
func (s *MemoryStore) view() *memoryTx {
	if s.agents == nil {
		s.agents = make(map[string]Agent)
	}
	return &memoryTx{agents: s.agents}
}

// memoryTx is the transaction-scoped view of a MemoryStore. It works on
// the store's map directly, under the mutex the store holds for it; the
// store rolls the map back if the transaction fails. Agents are stored by
// value and copied on the way in and out, with the key bytes cloned, so no
// caller shares memory with the store.
type memoryTx struct {
	agents map[string]Agent
}

func (tx *memoryTx) CreateAgent(ctx context.Context, a *Agent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := tx.agents[a.FQDN]; ok {
		return fmt.Errorf("registry: agent %s: %w", a.FQDN, ErrAlreadyExists)
	}
	tx.agents[a.FQDN] = cloneAgent(a)
	return nil
}

func (tx *memoryTx) Agent(ctx context.Context, fqdn string) (*Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a, ok := tx.agents[fqdn]
	if !ok {
		return nil, fmt.Errorf("registry: agent %s: %w", fqdn, ErrNotFound)
	}
	a = cloneAgent(&a)
	return &a, nil
}

func (tx *memoryTx) UpdateAgent(ctx context.Context, a *Agent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := tx.agents[a.FQDN]; !ok {
		return fmt.Errorf("registry: agent %s: %w", a.FQDN, ErrNotFound)
	}
	tx.agents[a.FQDN] = cloneAgent(a)
	return nil
}

func (tx *memoryTx) ListAgents(ctx context.Context) ([]*Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	list := make([]*Agent, 0, len(tx.agents))
	for _, a := range tx.agents {
		a = cloneAgent(&a)
		list = append(list, &a)
	}
	slices.SortFunc(list, func(a, b *Agent) int { return strings.Compare(a.FQDN, b.FQDN) })
	return list, nil
}

// cloneAgent copies a so that the copy shares no memory with it.
func cloneAgent(a *Agent) Agent {
	c := *a
	c.OperationalKey = bytes.Clone(a.OperationalKey)
	return c
}
