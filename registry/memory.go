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

// MemoryStore is the Store of the local profile: every agent, challenge
// and API key kept in memory, gone when the process exits. The zero value
// is ready to use and safe for concurrent use. It is not a test double;
// storetest proves it behaves like the SQLite store.
type MemoryStore struct {
	mu         sync.Mutex
	agents     map[string]Agent
	challenges map[string]Challenge
	apiKeys    map[string]APIKey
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

// PutChallenge implements Store.
func (s *MemoryStore) PutChallenge(ctx context.Context, c *Challenge) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().PutChallenge(ctx, c)
}

// Challenge implements Store.
func (s *MemoryStore) Challenge(ctx context.Context, fqdn string) (*Challenge, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().Challenge(ctx, fqdn)
}

// DeleteChallenge implements Store.
func (s *MemoryStore) DeleteChallenge(ctx context.Context, fqdn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().DeleteChallenge(ctx, fqdn)
}

// CreateAPIKey implements Store.
func (s *MemoryStore) CreateAPIKey(ctx context.Context, k *APIKey) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().CreateAPIKey(ctx, k)
}

// APIKeyByHash implements Store.
func (s *MemoryStore) APIKeyByHash(ctx context.Context, hash []byte) (*APIKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().APIKeyByHash(ctx, hash)
}

// ListAPIKeys implements Store.
func (s *MemoryStore) ListAPIKeys(ctx context.Context) ([]*APIKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().ListAPIKeys(ctx)
}

// DeleteAPIKey implements Store.
func (s *MemoryStore) DeleteAPIKey(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().DeleteAPIKey(ctx, id)
}

// InTransaction implements Store. The mutex is held for the whole of fn,
// which serialises transactions and keeps every other call out. If fn
// fails, or panics, the agents, challenges and API keys are put back as
// they were.
func (s *MemoryStore) InTransaction(ctx context.Context, fn func(tx Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	agents, challenges, apiKeys := maps.Clone(s.agents), maps.Clone(s.challenges), maps.Clone(s.apiKeys)
	committed := false
	defer func() {
		if !committed {
			s.agents, s.challenges, s.apiKeys = agents, challenges, apiKeys
		}
	}()
	if err := fn(s.view()); err != nil {
		return err
	}
	committed = true
	return nil
}

// view returns the Tx over the maps. The caller holds the mutex.
func (s *MemoryStore) view() *memoryTx {
	if s.agents == nil {
		s.agents = make(map[string]Agent)
	}
	if s.challenges == nil {
		s.challenges = make(map[string]Challenge)
	}
	if s.apiKeys == nil {
		s.apiKeys = make(map[string]APIKey)
	}
	return &memoryTx{agents: s.agents, challenges: s.challenges, apiKeys: s.apiKeys}
}

// memoryTx is the transaction-scoped view of a MemoryStore. It works on
// the store's maps directly, under the mutex the store holds for it; the
// store rolls the maps back if the transaction fails. Agents, challenges
// and API keys are stored by value and copied on the way in and out, with
// the byte slices cloned, so no caller shares memory with the store.
type memoryTx struct {
	agents     map[string]Agent
	challenges map[string]Challenge
	apiKeys    map[string]APIKey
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

func (tx *memoryTx) PutChallenge(ctx context.Context, c *Challenge) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tx.challenges[c.FQDN] = *c
	return nil
}

func (tx *memoryTx) Challenge(ctx context.Context, fqdn string) (*Challenge, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, ok := tx.challenges[fqdn]
	if !ok {
		return nil, fmt.Errorf("registry: challenge for %s: %w", fqdn, ErrNotFound)
	}
	return &c, nil
}

func (tx *memoryTx) DeleteChallenge(ctx context.Context, fqdn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := tx.challenges[fqdn]; !ok {
		return fmt.Errorf("registry: challenge for %s: %w", fqdn, ErrNotFound)
	}
	delete(tx.challenges, fqdn)
	return nil
}

func (tx *memoryTx) CreateAPIKey(ctx context.Context, k *APIKey) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := tx.apiKeys[k.ID]; ok {
		return fmt.Errorf("registry: api key %s: %w", k.ID, ErrAlreadyExists)
	}
	if _, err := tx.APIKeyByHash(ctx, k.Hash); err == nil {
		return fmt.Errorf("registry: api key %s: a key with the same hash %w", k.ID, ErrAlreadyExists)
	}
	tx.apiKeys[k.ID] = cloneAPIKey(k)
	return nil
}

func (tx *memoryTx) APIKeyByHash(ctx context.Context, hash []byte) (*APIKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A scan: the local profile has a handful of keys, and the SQLite
	// store is the one that indexes.
	for _, k := range tx.apiKeys {
		if bytes.Equal(k.Hash, hash) {
			k = cloneAPIKey(&k)
			return &k, nil
		}
	}
	return nil, fmt.Errorf("registry: api key by hash: %w", ErrNotFound)
}

func (tx *memoryTx) ListAPIKeys(ctx context.Context) ([]*APIKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	list := make([]*APIKey, 0, len(tx.apiKeys))
	for _, k := range tx.apiKeys {
		k = cloneAPIKey(&k)
		list = append(list, &k)
	}
	slices.SortFunc(list, func(a, b *APIKey) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return list, nil
}

func (tx *memoryTx) DeleteAPIKey(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := tx.apiKeys[id]; !ok {
		return fmt.Errorf("registry: api key %s: %w", id, ErrNotFound)
	}
	delete(tx.apiKeys, id)
	return nil
}

// cloneAgent copies a so that the copy shares no memory with it.
func cloneAgent(a *Agent) Agent {
	c := *a
	c.OperationalKey = bytes.Clone(a.OperationalKey)
	return c
}

// cloneAPIKey copies k so that the copy shares no memory with it.
func cloneAPIKey(k *APIKey) APIKey {
	c := *k
	c.Hash = bytes.Clone(k.Hash)
	return c
}
