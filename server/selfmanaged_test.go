package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dnsid-ai/server/registry"
)

// selfManagedDomain is a name of the agent's own, outside the test zone.
const selfManagedDomain = "agent.example.org"

// registerSelfManaged registers an agent on its own name, the way dnsid-go
// does for a self-managed registration: a domain and no managed field.
func registerSelfManaged(t *testing.T, h http.Handler, domain string, key JWK) AgentCreated {
	t.Helper()
	rec := do(t, h, http.MethodPost, "/api/v1/agent", map[string]any{"domain": domain, "public_key": key})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body.String())
	}
	var created AgentCreated
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	return created
}

// TestCreateSelfManagedAgent checks the gate and the self-managed path of
// registration: refused by default, and with Deps.AllowSelfManaged an
// agent on its own name outside the zone, stored as self-managed.
func TestCreateSelfManagedAgent(t *testing.T) {
	_, key := testAgentKey(t)
	tests := []struct {
		name     string
		allow    bool
		body     any
		wantCode int
		wantErr  string
	}{
		{"refused by default", false, map[string]any{"domain": selfManagedDomain, "public_key": key}, http.StatusForbidden, codeSelfManagedDisabled},
		{"managed false refused by default", false, CreateAgentRequest{Managed: false, Domain: selfManagedDomain, PublicKey: key}, http.StatusForbidden, codeSelfManagedDisabled},
		{"allowed", true, map[string]any{"domain": selfManagedDomain, "public_key": key}, http.StatusCreated, ""},
		{"allowed with sdk extras", true, map[string]any{"domain": selfManagedDomain, "name": "agent", "root_domain": "example.org", "public_key": key, "environment": "production", "tier": "live"}, http.StatusCreated, ""},
		{"managed still works", true, CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key}, http.StatusCreated, ""},
		{"domain required", true, map[string]any{"name": "alice", "public_key": key}, http.StatusBadRequest, codeInvalidRequest},
		{"domain in the zone", true, map[string]any{"domain": "alice." + testZone, "public_key": key}, http.StatusBadRequest, codeInvalidName},
		{"domain is the zone", true, map[string]any{"domain": testZone, "public_key": key}, http.StatusBadRequest, codeInvalidName},
		{"bad domain", true, map[string]any{"domain": "not a name", "public_key": key}, http.StatusBadRequest, codeInvalidName},
		{"no public key", true, map[string]any{"domain": selfManagedDomain}, http.StatusBadRequest, codeInvalidRequest},
		{"governance domain is not the entity", true, map[string]any{"domain": selfManagedDomain, "governance_domain": "other.test", "public_key": key}, http.StatusBadRequest, codeInvalidRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, store := newTestServer(t, Deps{AllowSelfManaged: tt.allow})
			rec := do(t, h, http.MethodPost, "/api/v1/agent", tt.body)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantErr != "" {
				if got := decodeError(t, rec); got.Error != tt.wantErr {
					t.Fatalf("error = %q, want %q (%s)", got.Error, tt.wantErr, got.Message)
				}
				if list, _ := store.ListAgents(t.Context(), "", 0); len(list) != 0 {
					t.Fatalf("a refused registration stored %d agents", len(list))
				}
				return
			}
			var created AgentCreated
			if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
				t.Fatal(err)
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
			if tt.name == "managed still works" {
				if agent.SelfManaged || created.Domain != "alice."+testZone {
					t.Fatalf("managed registration gave %+v", agent)
				}
				return
			}
			if !agent.SelfManaged || created.Domain != selfManagedDomain || created.ID != selfManagedDomain || created.Name != selfManagedDomain {
				t.Fatalf("created = %+v stored %+v, want a self-managed agent on %s", created, agent, selfManagedDomain)
			}
			if want := "https://" + selfManagedDomain + registry.OperationalKeyPath; created.PublicationConfig.KuURL != want {
				t.Fatalf("ku_url = %q, want %q: the agent hosts its key over HTTPS", created.PublicationConfig.KuURL, want)
			}
		})
	}
}

// TestSelfManagedStatusAndHost checks that a self-managed agent's status
// says the agent hosts its own documents, that ku_url is https on its
// name whatever scheme the server is reached by, and that a request for
// the agent's name is not claimed by host routing: the registry does not
// serve a key there.
func TestSelfManagedStatusAndHost(t *testing.T) {
	_, key := testAgentKey(t)
	h, _ := newTestServer(t, Deps{AllowSelfManaged: true, BaseURL: "http://registry.example"})
	created := registerSelfManaged(t, h, selfManagedDomain, key)
	managed := register(t, h, "alice", key)

	rec := do(t, h, http.MethodGet, "/api/v1/agent/"+created.Domain+"/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var detail AgentDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	switch {
	case detail.Managed != Self:
		t.Fatalf("managed = %q, want %q", detail.Managed, Self)
	case detail.ProtocolStatus.State != PROVISIONING || detail.Challenge == "":
		t.Fatalf("a new self-managed agent should be PROVISIONING with a challenge: %+v", detail)
	case detail.PublicationConfig.KuURL != "https://"+selfManagedDomain+registry.OperationalKeyPath:
		t.Fatalf("ku_url = %q", detail.PublicationConfig.KuURL)
	case detail.PublicationConfig != created.PublicationConfig:
		t.Fatalf("publication_config differs from the create response: %+v", detail.PublicationConfig)
	}

	tests := []struct {
		name string
		host string
		path string
		want int
	}{
		{"managed agent's name serves its key", managed.Domain, registry.OperationalKeyPath, http.StatusOK},
		{"self-managed name serves no key", created.Domain, registry.OperationalKeyPath, http.StatusNotFound},
		{"self-managed name is the api", created.Domain, "/health", http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			req.Host = tt.host
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("GET %s on %s = %d, want %d; body %s", tt.path, tt.host, rec.Code, tt.want, rec.Body.String())
			}
		})
	}
}
