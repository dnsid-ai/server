package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/sqlite"
	"github.com/dnsid-ai/server/storetest"
)

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 123456789, time.UTC)

func open(t *testing.T, path string) *sqlite.Store {
	t.Helper()
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open(%s): %v", path, err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

func TestMemoryStore(t *testing.T) {
	storetest.Run(t, func() registry.Store { return open(t, sqlite.Memory) })
}

func TestFileStore(t *testing.T) {
	storetest.Run(t, func() registry.Store {
		return open(t, filepath.Join(t.TempDir(), "registry.db"))
	})
}

// TestFileStoreSurvivesReopen checks that a file-backed store keeps its
// agents across Close and Open, that the schema is applied once, and that
// a time round-trips to the nanosecond in UTC.
func TestFileStoreSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	first, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	want := registry.NewAgent("a.example.test", t0.In(time.FixedZone("plus-two", 2*60*60)))
	if err := want.Revoke("keyCompromise", t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := first.CreateAgent(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second := open(t, path)
	got, err := second.GetAgent(context.Background(), "a.example.test")
	if err != nil {
		t.Fatalf("GetAgent after reopen: %v", err)
	}
	if got.State != dnsidlog.AgentStateRevoked || got.RevocationReason != "keyCompromise" {
		t.Errorf("agent after reopen = %+v, want REVOKED for keyCompromise", got)
	}
	if !got.LastTransitionAt.Equal(want.LastTransitionAt) {
		t.Errorf("LastTransitionAt = %v, want %v", got.LastTransitionAt, want.LastTransitionAt)
	}
	if got.LastTransitionAt.Location() != time.UTC {
		t.Errorf("LastTransitionAt location = %v, want UTC", got.LastTransitionAt.Location())
	}
}

// TestMemoryStoresAreSeparate checks that two Memory stores do not share a
// database.
func TestMemoryStoresAreSeparate(t *testing.T) {
	a, b := open(t, sqlite.Memory), open(t, sqlite.Memory)
	if err := a.CreateAgent(context.Background(), registry.NewAgent("a.example.test", t0)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GetAgent(context.Background(), "a.example.test"); !errors.Is(err, registry.ErrAgentNotFound) {
		t.Errorf("GetAgent on the other store: %v, want ErrAgentNotFound", err)
	}
}

// TestConcurrent hammers one store from many goroutines under the race
// detector. Each goroutine creates its own agent in a transaction and
// reads a shared one outside it.
func TestConcurrent(t *testing.T) {
	s := open(t, sqlite.Memory)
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

// TestPanicRollsBack checks that a transaction whose fn panics leaves the
// store as it was and releases the connection.
func TestPanicRollsBack(t *testing.T) {
	s := open(t, sqlite.Memory)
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
