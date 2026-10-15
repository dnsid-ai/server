package registry

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
)

// MemoryStore is a Store that keeps agents in memory. It is the local
// profile's store: a server started with nothing else configured runs on
// it, and loses everything on exit. It is safe for concurrent use. A
// transaction holds the store's lock until it ends, so transactions run
// one at a time and a transaction never waits on anything but the lock.
type MemoryStore struct {
	mu     sync.Mutex
	agents agentTable
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{agents: agentTable{}}
}

// CreateAgent implements Store.
func (s *MemoryStore) CreateAgent(ctx context.Context, a *Agent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agents.create(a)
}

// GetAgent implements Store.
func (s *MemoryStore) GetAgent(ctx context.Context, fqdn string) (*Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agents.get(fqdn)
}

// UpdateAgent implements Store.
func (s *MemoryStore) UpdateAgent(ctx context.Context, a *Agent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agents.update(a)
}

// ListAgents implements Store.
func (s *MemoryStore) ListAgents(ctx context.Context) ([]*Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agents.list(), nil
}

// InTransaction implements Store. The transaction works on a copy of the
// table and the copy replaces the table on commit, so a rolled-back
// transaction leaves no trace, whether fn returned an error or panicked.
func (s *MemoryStore) InTransaction(ctx context.Context, fn func(tx Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx := &memoryTx{agents: maps.Clone(s.agents)}
	if err := fn(tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.agents = tx.agents
	return nil
}

// memoryTx is a transaction on a MemoryStore: the Store that fn sees
// inside InTransaction. It owns a copy of the table and needs no lock,
// since the store stays locked while it lives.
type memoryTx struct {
	agents agentTable
}

func (tx *memoryTx) CreateAgent(ctx context.Context, a *Agent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return tx.agents.create(a)
}

func (tx *memoryTx) GetAgent(ctx context.Context, fqdn string) (*Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return tx.agents.get(fqdn)
}

func (tx *memoryTx) UpdateAgent(ctx context.Context, a *Agent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return tx.agents.update(a)
}

func (tx *memoryTx) ListAgents(ctx context.Context) ([]*Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return tx.agents.list(), nil
}

// InTransaction joins the enclosing transaction.
func (tx *memoryTx) InTransaction(ctx context.Context, fn func(tx Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(tx)
}

// agentTable is the agents of a MemoryStore by FQDN. A value in the table
// is never changed in place: a write stores a fresh copy and a read hands
// out one, so a transaction can start from a shallow clone of the table
// and the store's own values stay untouched until the clone replaces them.
type agentTable map[string]*Agent

func (t agentTable) create(a *Agent) error {
	if _, ok := t[a.FQDN]; ok {
		return ErrAgentExists
	}
	t[a.FQDN] = a.clone()
	return nil
}

func (t agentTable) get(fqdn string) (*Agent, error) {
	a, ok := t[fqdn]
	if !ok {
		return nil, ErrAgentNotFound
	}
	return a.clone(), nil
}

func (t agentTable) update(a *Agent) error {
	if _, ok := t[a.FQDN]; !ok {
		return ErrAgentNotFound
	}
	t[a.FQDN] = a.clone()
	return nil
}

func (t agentTable) list() []*Agent {
	out := make([]*Agent, 0, len(t))
	for _, a := range t {
		out = append(out, a.clone())
	}
	slices.SortFunc(out, func(a, b *Agent) int { return strings.Compare(a.FQDN, b.FQDN) })
	return out
}

// clone returns a copy of a that shares nothing with it.
func (a *Agent) clone() *Agent {
	c := *a
	return &c
}
