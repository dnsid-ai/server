package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dnsid-ai/server/registry"
)

// storeWithKey returns a memory store holding one key with the role and
// the key string that authenticates as it.
func storeWithKey(t *testing.T, role Role) (*registry.MemoryStore, string) {
	t.Helper()
	store := &registry.MemoryStore{}
	key, err := GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	k := &registry.APIKey{ID: "k-" + string(role), Name: "test", Role: string(role), Hash: HashAPIKey(key), CreatedAt: time.Now()}
	if err := store.CreateAPIKey(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	return store, key
}

func TestGenerateAPIKey(t *testing.T) {
	a, err := GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two generated keys are the same")
	}
	if len(a) < MinAPIKeyLength || strings.ContainsAny(a, "+/= ") {
		t.Fatalf("key %q is not unpadded base64url of at least %d characters", a, MinAPIKeyLength)
	}
	if len(HashAPIKey(a)) != 32 {
		t.Fatalf("HashAPIKey returned %d bytes, want 32", len(HashAPIKey(a)))
	}
}

func TestAPIKeysAuthenticate(t *testing.T) {
	store, admin := storeWithKey(t, RoleAdmin)
	memberStore, member := storeWithKey(t, RoleMember)
	tests := []struct {
		name          string
		store         registry.Store
		header        string
		wantPrincipal *Principal
		wantErr       bool
	}{
		{"admin key", store, "Bearer " + admin, &Principal{Name: "k-admin", Role: RoleAdmin}, false},
		{"member key", memberStore, "Bearer " + member, &Principal{Name: "k-member", Role: RoleMember}, false},
		{"scheme is case-insensitive", store, "bearer " + admin, &Principal{Name: "k-admin", Role: RoleAdmin}, false},
		{"unknown key", store, "Bearer " + member, nil, false},
		{"no header", store, "", nil, false},
		{"empty bearer", store, "Bearer ", nil, false},
		{"other scheme", store, "Basic " + admin, nil, false},
		{"store failure", failingStore{}, "Bearer " + admin, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/agent", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			got, err := APIKeys{Store: tt.store}.Authenticate(req)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			switch {
			case tt.wantPrincipal == nil && got != nil:
				t.Fatalf("principal = %+v, want none", got)
			case tt.wantPrincipal != nil && (got == nil || *got != *tt.wantPrincipal):
				t.Fatalf("principal = %+v, want %+v", got, tt.wantPrincipal)
			}
		})
	}
}

// TestAPIKeysRevoked checks a key stops authenticating the moment it is
// deleted, with nothing cached.
func TestAPIKeysRevoked(t *testing.T) {
	store, key := storeWithKey(t, RoleAdmin)
	auth := APIKeys{Store: store}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agent", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	if p, err := auth.Authenticate(req); err != nil || p == nil {
		t.Fatalf("before revoke: %+v, %v", p, err)
	}
	if err := store.DeleteAPIKey(t.Context(), "k-admin"); err != nil {
		t.Fatal(err)
	}
	if p, err := auth.Authenticate(req); err != nil || p != nil {
		t.Fatalf("after revoke: %+v, %v, want no principal", p, err)
	}
}

func TestChain(t *testing.T) {
	store, admin := storeWithKey(t, RoleAdmin)
	tests := []struct {
		name   string
		chain  Chain
		header string
		want   *Principal
		err    bool
	}{
		{"first match wins", Chain{APIKeys{Store: store}, Anonymous{}}, "Bearer " + admin, &Principal{Name: "k-admin", Role: RoleAdmin}, false},
		{"falls through to the next", Chain{APIKeys{Store: store}, Anonymous{}}, "", &Principal{Name: "anonymous", Role: RoleAdmin}, false},
		{"nobody matches", Chain{APIKeys{Store: store}, denyAll{}}, "Bearer nope", nil, false},
		{"empty chain", Chain{}, "Bearer " + admin, nil, false},
		{"failure stops the chain", Chain{failingAuthenticator{}, Anonymous{}}, "", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/agent", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			got, err := tt.chain.Authenticate(req)
			if (err != nil) != tt.err {
				t.Fatalf("err = %v, want error %v", err, tt.err)
			}
			switch {
			case tt.want == nil && got != nil:
				t.Fatalf("principal = %+v, want none", got)
			case tt.want != nil && (got == nil || *got != *tt.want):
				t.Fatalf("principal = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestAPIKeyIsAdminThroughNew is 6.1's done-when: a request carrying the
// bootstrap key reaches a handler under /api/v1 as an admin.
func TestAPIKeyIsAdminThroughNew(t *testing.T) {
	store := &registry.MemoryStore{}
	key, err := EnsureBootstrapKey(t.Context(), store, "")
	if err != nil {
		t.Fatal(err)
	}
	var got Principal
	h := New(Deps{Store: store, Authenticator: APIKeys{Store: store}}, WithHandler("GET /api/v1/whoami", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = PrincipalFrom(r.Context())
	})))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || got.Role != RoleAdmin || got.Name == "" {
		t.Fatalf("status %d principal %+v, want 200 as an admin", rec.Code, got)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/whoami", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("without the key: %d, want 401", rec.Code)
	}
}

func TestEnsureBootstrapKey(t *testing.T) {
	ctx := t.Context()
	t.Run("generates once on an empty store", func(t *testing.T) {
		store := &registry.MemoryStore{}
		key, err := EnsureBootstrapKey(ctx, store, "")
		if err != nil || key == "" {
			t.Fatalf("first call = %q, %v; want a generated key", key, err)
		}
		k, err := store.APIKeyByHash(ctx, HashAPIKey(key))
		if err != nil || k.Role != string(RoleAdmin) || k.Name != BootstrapKeyName {
			t.Fatalf("stored key = %+v, %v; want an admin named %q", k, err, BootstrapKeyName)
		}
		again, err := EnsureBootstrapKey(ctx, store, "")
		if err != nil || again != "" {
			t.Fatalf("second call = %q, %v; want nothing generated", again, err)
		}
		if list, _ := store.ListAPIKeys(ctx); len(list) != 1 {
			t.Fatalf("%d keys after two calls, want 1", len(list))
		}
	})
	t.Run("stores the operator's key and is idempotent", func(t *testing.T) {
		store := &registry.MemoryStore{}
		const operator = "operator-supplied-key-of-decent-length"
		for range 2 {
			key, err := EnsureBootstrapKey(ctx, store, operator)
			if err != nil || key != "" {
				t.Fatalf("got %q, %v; want nothing generated", key, err)
			}
		}
		list, _ := store.ListAPIKeys(ctx)
		if len(list) != 1 || list[0].Role != string(RoleAdmin) || string(list[0].Hash) != string(HashAPIKey(operator)) {
			t.Fatalf("keys = %+v, want the one operator key as admin", list)
		}
	})
	t.Run("the operator's key is added beside existing keys", func(t *testing.T) {
		store, _ := storeWithKey(t, RoleMember)
		if _, err := EnsureBootstrapKey(ctx, store, "another-operator-key-of-decent-length"); err != nil {
			t.Fatal(err)
		}
		if list, _ := store.ListAPIKeys(ctx); len(list) != 2 {
			t.Fatalf("%d keys, want 2", len(list))
		}
	})
	t.Run("nothing generated when keys exist", func(t *testing.T) {
		store, _ := storeWithKey(t, RoleMember)
		key, err := EnsureBootstrapKey(ctx, store, "")
		if err != nil || key != "" {
			t.Fatalf("got %q, %v; want nothing generated", key, err)
		}
	})
	t.Run("a short operator key is refused", func(t *testing.T) {
		store := &registry.MemoryStore{}
		if _, err := EnsureBootstrapKey(ctx, store, "short"); err == nil {
			t.Fatal("a key below the minimum length was accepted")
		}
		if list, _ := store.ListAPIKeys(ctx); len(list) != 0 {
			t.Fatalf("%d keys stored after a refusal, want 0", len(list))
		}
	})
	t.Run("store failure is reported", func(t *testing.T) {
		if _, err := EnsureBootstrapKey(ctx, failingStore{}, ""); err == nil {
			t.Fatal("no error from a failing store")
		}
	})
}

// failingStore is a Store whose every call fails.
type failingStore struct{ registry.Store }

var errStore = errors.New("store unavailable")

func (failingStore) APIKeyByHash(context.Context, []byte) (*registry.APIKey, error) {
	return nil, errStore
}
func (failingStore) ListAPIKeys(context.Context) ([]*registry.APIKey, error) { return nil, errStore }
func (failingStore) InTransaction(context.Context, func(registry.Tx) error) error {
	return errStore
}
