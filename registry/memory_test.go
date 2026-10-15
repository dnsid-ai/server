package registry_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/storetest"
)

func TestMemoryStore(t *testing.T) {
	storetest.Run(t, func() registry.Store { return registry.NewMemoryStore() })
}

// TestMemoryStoreConcurrent hammers one store from many goroutines so the
// race detector sees the locking. Each goroutine creates its own agent in
// a transaction and reads a shared one outside it.
func TestMemoryStoreConcurrent(t *testing.T) {
	s := registry.NewMemoryStore()
	if err := s.CreateAgent(context.Background(), registry.NewAgent("shared.example.test", t0)); err != nil {
		t.Fatal(err)
	}
	const n = 32
	var wg sync.WaitGroup
	errs := make(chan error, 2*n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fqdn := fmt.Sprintf("agent-%d.example.test", i)
			errs <- s.InTransaction(context.Background(), func(tx registry.Store) error {
				if err := tx.CreateAgent(context.Background(), registry.NewAgent(fqdn, t0)); err != nil {
					return err
				}
				_, err := tx.GetAgent(context.Background(), "shared.example.test")
				return err
			})
			_, err := s.GetAgent(context.Background(), "shared.example.test")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	all, err := s.ListAgents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != n+1 {
		t.Errorf("ListAgents returned %d agents, want %d", len(all), n+1)
	}
}

// TestMemoryStorePanicRollsBack checks that a transaction whose fn panics
// leaves the store as it was and unlocked.
func TestMemoryStorePanicRollsBack(t *testing.T) {
	s := registry.NewMemoryStore()
	func() {
		defer func() {
			if recover() == nil {
				t.Error("InTransaction swallowed the panic")
			}
		}()
		_ = s.InTransaction(context.Background(), func(tx registry.Store) error {
			if err := tx.CreateAgent(context.Background(), registry.NewAgent("a.example.test", t0)); err != nil {
				return err
			}
			panic("boom")
		})
	}()
	if _, err := s.GetAgent(context.Background(), "a.example.test"); !errors.Is(err, registry.ErrAgentNotFound) {
		t.Errorf("GetAgent after a panicking transaction: %v, want ErrAgentNotFound", err)
	}
}
