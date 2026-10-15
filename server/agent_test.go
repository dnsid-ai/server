package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dnsid-ai/server/registry"
)

const testZone = "agents.example.test"

// testAgentKey returns a fresh Ed25519 key and its public JWK as the request
// carries it.
func testAgentKey(t *testing.T) (ed25519.PrivateKey, JWK) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, JWK{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub), "alg": "EdDSA", "kid": "k1"}
}

// newTestServer builds a handler on a fresh memory store with the test
// zone and anonymous auth, the way the local profile runs.
func newTestServer(t *testing.T, deps Deps) (http.Handler, *registry.MemoryStore) {
	t.Helper()
	store := &registry.MemoryStore{}
	deps.Store = store
	if deps.Authenticator == nil {
		deps.Authenticator = Anonymous{}
	}
	if deps.Zone == "" {
		deps.Zone = testZone
	}
	return New(deps), store
}

// do sends a JSON request and returns the recorder.
func do(t *testing.T, h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	switch b := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(b))
	default:
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// decodeError reads the error shape out of a response.
func decodeError(t *testing.T, rec *httptest.ResponseRecorder) ErrorResponse {
	t.Helper()
	var body ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding error body %q: %v", rec.Body.String(), err)
	}
	if body.Error == "" || body.Message == "" {
		t.Fatalf("error body %+v lacks a code or a message", body)
	}
	return body
}

func TestCreateAgent(t *testing.T) {
	_, key := testAgentKey(t)
	tests := []struct {
		name       string
		deps       Deps
		body       any
		wantCode   int
		wantErr    string
		wantDomain string
	}{
		{"assigned name", Deps{}, CreateAgentRequest{Managed: true, PublicKey: key}, http.StatusCreated, "", ""},
		{"caller name", Deps{}, CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key}, http.StatusCreated, "", "alice." + testZone},
		{"caller domain", Deps{}, CreateAgentRequest{Managed: true, Domain: "bob." + testZone, PublicKey: key}, http.StatusCreated, "", "bob." + testZone},
		{"root domain is the zone", Deps{}, CreateAgentRequest{Managed: true, Name: "carol", RootDomain: testZone, PublicKey: key}, http.StatusCreated, "", "carol." + testZone},
		{"governance domain is the entity", Deps{Entity: "example.test"}, CreateAgentRequest{Managed: true, Name: "dave", GovernanceDomain: "example.test", PublicKey: key}, http.StatusCreated, "", "dave." + testZone},
		{"sdk extras are ignored", Deps{}, map[string]any{"managed": true, "name": "erin", "public_key": key, "environment": "production", "tier": "standard", "metadata": map[string]any{"a": 1}}, http.StatusCreated, "", "erin." + testZone},
		{"managed false", Deps{}, CreateAgentRequest{Managed: false, Name: "alice", PublicKey: key}, http.StatusForbidden, codeSelfManagedDisabled, ""},
		{"managed absent", Deps{}, map[string]any{"name": "alice", "public_key": key}, http.StatusForbidden, codeSelfManagedDisabled, ""},
		{"no public key", Deps{}, CreateAgentRequest{Managed: true, Name: "alice"}, http.StatusBadRequest, codeInvalidRequest, ""},
		{"private key", Deps{}, CreateAgentRequest{Managed: true, Name: "alice", PublicKey: JWK{"kty": "OKP", "crv": "Ed25519", "x": key["x"], "d": key["x"]}}, http.StatusBadRequest, codeInvalidPublicKey, ""},
		{"rsa key", Deps{}, CreateAgentRequest{Managed: true, Name: "alice", PublicKey: JWK{"kty": "RSA", "n": "AQAB", "e": "AQAB"}}, http.StatusBadRequest, codeInvalidPublicKey, ""},
		{"domain outside the zone", Deps{}, CreateAgentRequest{Managed: true, Domain: "alice.other.test", PublicKey: key}, http.StatusBadRequest, codeInvalidName, ""},
		{"bad name", Deps{}, CreateAgentRequest{Managed: true, Name: "al ice", PublicKey: key}, http.StatusBadRequest, codeInvalidName, ""},
		{"root domain is not the zone", Deps{}, CreateAgentRequest{Managed: true, Name: "alice", RootDomain: "other.test", PublicKey: key}, http.StatusBadRequest, codeInvalidName, ""},
		{"governance domain is not the entity", Deps{}, CreateAgentRequest{Managed: true, Name: "alice", GovernanceDomain: "other.test", PublicKey: key}, http.StatusBadRequest, codeInvalidRequest, ""},
		{"empty body", Deps{}, nil, http.StatusBadRequest, codeInvalidRequest, ""},
		{"not json", Deps{}, "{", http.StatusBadRequest, codeInvalidRequest, ""},
		{"no zone", Deps{Zone: " "}, CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key}, http.StatusServiceUnavailable, codeZoneNotConfigured, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deps := tt.deps
			if deps.Zone == " " {
				deps.Zone = ""
				deps.Store = &registry.MemoryStore{}
				deps.Authenticator = Anonymous{}
			}
			var h http.Handler
			var store *registry.MemoryStore
			if deps.Zone == "" && tt.deps.Zone == " " {
				h = New(deps)
			} else {
				h, store = newTestServer(t, deps)
			}
			rec := do(t, h, http.MethodPost, "/api/v1/agent", tt.body)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantErr != "" {
				if got := decodeError(t, rec); got.Error != tt.wantErr {
					t.Fatalf("error = %q, want %q (%s)", got.Error, tt.wantErr, got.Message)
				}
				if store != nil {
					if list, _ := store.ListAgents(t.Context()); len(list) != 0 {
						t.Fatalf("a refused registration stored %d agents", len(list))
					}
				}
				return
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q", ct)
			}
			var created AgentCreated
			if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
				t.Fatalf("decoding %s: %v", rec.Body.String(), err)
			}
			if tt.wantDomain != "" && created.Domain != tt.wantDomain {
				t.Fatalf("domain = %q, want %q", created.Domain, tt.wantDomain)
			}
			if !strings.HasSuffix(created.Domain, "."+testZone) || created.ID != created.Domain || created.DomainDisplay != created.Domain {
				t.Fatalf("created = %+v", created)
			}
			if created.Name+"."+testZone != created.Domain {
				t.Fatalf("name = %q, want the label of %q", created.Name, created.Domain)
			}
			if created.Status != statusVerification {
				t.Fatalf("status = %q, want %q", created.Status, statusVerification)
			}
			wantStatusURL := "http://example.com/api/v1/agent/" + created.Domain + "/status"
			if created.StatusURL != wantStatusURL || created.PublicationConfig.StatusURL != wantStatusURL {
				t.Fatalf("status_url = %q / %q, want %q", created.StatusURL, created.PublicationConfig.StatusURL, wantStatusURL)
			}
			wantEntity := tt.deps.Entity
			if wantEntity == "" {
				wantEntity = testZone
			}
			if created.PublicationConfig.GovernanceID != wantEntity || created.PublicationConfig.PublishProfile != publishProfile {
				t.Fatalf("publication_config = %+v", created.PublicationConfig)
			}
			if created.OIDCIssuerURL != "http://example.com" {
				t.Fatalf("oidc_issuer_url = %q", created.OIDCIssuerURL)
			}

			agent, err := store.Agent(t.Context(), created.Domain)
			if err != nil {
				t.Fatalf("stored agent: %v", err)
			}
			if agent.State != registry.StateProvisioning {
				t.Fatalf("stored state = %s, want PROVISIONING", agent.State)
			}
			if _, err := store.Challenge(t.Context(), created.Domain); err != nil {
				t.Fatalf("stored challenge: %v", err)
			}
		})
	}
}

func TestCreateAgentDuplicate(t *testing.T) {
	_, key := testAgentKey(t)
	h, _ := newTestServer(t, Deps{})
	if rec := do(t, h, http.MethodPost, "/api/v1/agent", CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key}); rec.Code != http.StatusCreated {
		t.Fatalf("first create = %d: %s", rec.Code, rec.Body.String())
	}
	rec := do(t, h, http.MethodPost, "/api/v1/agent", CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key})
	if rec.Code != http.StatusConflict {
		t.Fatalf("second create = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if got := decodeError(t, rec); got.Error != codeAgentExists {
		t.Fatalf("error = %q, want %q", got.Error, codeAgentExists)
	}
}

func TestCreateAgentUsesBaseURL(t *testing.T) {
	_, key := testAgentKey(t)
	h, _ := newTestServer(t, Deps{BaseURL: "https://registry.example"})
	rec := do(t, h, http.MethodPost, "/api/v1/agent", CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body.String())
	}
	var created AgentCreated
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	want := "https://registry.example/api/v1/agent/alice." + testZone + "/status"
	if created.StatusURL != want {
		t.Fatalf("status_url = %q, want %q", created.StatusURL, want)
	}
}

func TestStatusName(t *testing.T) {
	tests := []struct {
		state registry.State
		want  string
	}{
		{registry.StatePending, "PENDING"},
		{registry.StateProvisioning, "VERIFICATION"},
		{registry.StateVerifying, "VERIFYING"},
		{registry.StateActive, "READY"},
		{registry.StateRetired, "RETIRED"},
		{registry.StateRevoked, "REVOKED"},
	}
	for _, tt := range tests {
		if got := statusName(tt.state); got != tt.want {
			t.Errorf("statusName(%s) = %q, want %q", tt.state, got, tt.want)
		}
	}
}
