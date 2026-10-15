package sqlite_test

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/sqlite"
	"github.com/dnsid-ai/server/storetest"
	_ "modernc.org/sqlite"
)

// open opens a fresh database in a temporary directory and closes it when
// the test ends.
func open(t *testing.T) *sqlite.Store {
	t.Helper()
	s, err := sqlite.Open(filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

func TestStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) registry.Store { return open(t) })
}

// TestReopen checks that agents survive a close and reopen, that reopening
// does not reapply migrations, and that the parent directory is created.
func TestReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "registry.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	a := &registry.Agent{
		FQDN:             "a.example.test",
		State:            registry.StatePending,
		OperationalKey:   registry.Key{JWK: []byte(`{"kty":"OKP"}`), Since: time.Date(2026, 10, 15, 9, 0, 0, 1, time.UTC)},
		SelfManaged:      true,
		CreatedAt:        time.Date(2026, 10, 15, 9, 0, 0, 1, time.UTC),
		UpdatedAt:        time.Date(2026, 10, 15, 9, 0, 0, 2, time.UTC),
		LastTransitionAt: time.Date(2026, 10, 15, 9, 0, 0, 3, time.UTC),
	}
	if err := s.CreateAgent(t.Context(), a); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s, err = sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open again: %v", err)
	}
	defer s.Close()
	got, err := s.Agent(t.Context(), a.FQDN)
	if err != nil {
		t.Fatalf("Agent after reopen: %v", err)
	}
	if got.State != a.State || !bytes.Equal(got.OperationalKey.JWK, a.OperationalKey.JWK) || !got.OperationalKey.Since.Equal(a.OperationalKey.Since) || got.SelfManaged != a.SelfManaged || !got.LastTransitionAt.Equal(a.LastTransitionAt) {
		t.Errorf("Agent after reopen = %+v, want %+v", got, a)
	}
	if v := s.SchemaVersion(); v != 8 {
		t.Errorf("SchemaVersion = %d, want 8", v)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("database file: %v", err)
	}
}

// TestNewerSchemaRefused checks that a database written by a newer server,
// whose schema version this one does not know, is refused rather than used.
func TestNewerSchemaRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO schema_version (version, applied_at) VALUES (9999, 'later')`); err != nil {
		t.Fatalf("insert future version: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("db.Close: %v", err)
	}
	s, err = sqlite.Open(path)
	if err == nil {
		s.Close()
		t.Fatal("Open of a newer schema succeeded, want an error")
	}
	if !errors.Is(err, sqlite.ErrSchemaTooNew) {
		t.Errorf("Open = %v, want ErrSchemaTooNew", err)
	}
}

// TestNilOperationalKey checks that an agent without a key round-trips as
// an empty key rather than failing the NOT NULL constraint.
func TestNilOperationalKey(t *testing.T) {
	s := open(t)
	a := &registry.Agent{FQDN: "a.example.test", State: registry.StatePending}
	if err := s.CreateAgent(t.Context(), a); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	got, err := s.Agent(t.Context(), a.FQDN)
	if err != nil {
		t.Fatalf("Agent: %v", err)
	}
	if len(got.OperationalKey.JWK) != 0 || len(got.KeyHistory) != 0 {
		t.Errorf("OperationalKey = %+v with history %v, want empty", got.OperationalKey, got.KeyHistory)
	}
	if !got.CreatedAt.IsZero() {
		t.Errorf("CreatedAt = %v, want the zero time", got.CreatedAt)
	}
}
