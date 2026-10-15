package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dnsid-ai/server/registry"
)

// fakeLookup knows the agents in its map and fails every lookup with err
// when it is set.
type fakeLookup struct {
	agents map[string]*registry.Agent
	err    error
	calls  []string
}

func (f *fakeLookup) Lookup(_ context.Context, fqdn string) (*registry.Agent, *registry.Challenge, error) {
	f.calls = append(f.calls, fqdn)
	if f.err != nil {
		return nil, nil, f.err
	}
	a, ok := f.agents[fqdn]
	if !ok {
		return nil, nil, fmt.Errorf("registry: agent %q: %w", fqdn, registry.ErrNotFound)
	}
	return a, nil, nil
}

func TestHostName(t *testing.T) {
	tests := []struct {
		host string
		want string
	}{
		{"alice.agents.example.test", "alice.agents.example.test"},
		{"Alice.Agents.Example.Test.", "alice.agents.example.test"},
		{"alice.agents.example.test:8443", "alice.agents.example.test"},
		{"localhost:8080", "localhost"},
		{"127.0.0.1:8080", "127.0.0.1"},
		{"[::1]:8080", "::1"},
		{"[::1]", "[::1]"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := hostName(tt.host); got != tt.want {
			t.Errorf("hostName(%q) = %q, want %q", tt.host, got, tt.want)
		}
	}
}

func TestBaseHostName(t *testing.T) {
	tests := []struct {
		baseURL string
		want    string
	}{
		{"", ""},
		{"https://registry.example", "registry.example"},
		{"https://Registry.Example:8443/", "registry.example"},
		{"http://localhost:8080", "localhost"},
		{"://bad", ""},
	}
	for _, tt := range tests {
		if got := baseHostName(tt.baseURL); got != tt.want {
			t.Errorf("baseHostName(%q) = %q, want %q", tt.baseURL, got, tt.want)
		}
	}
}

// TestHostRouter drives the router with a fake lookup and two stub
// handlers, and checks which one answers and whether the lookup ran.
func TestHostRouter(t *testing.T) {
	alice := &registry.Agent{FQDN: "alice.agents.example.test", State: registry.StateActive}
	self := &registry.Agent{FQDN: "agent.example.org", State: registry.StateActive, SelfManaged: true}
	tests := []struct {
		name       string
		baseHost   string
		host       string
		err        error
		want       string
		wantCode   int
		wantLookup bool
	}{
		{"base host is the api without a lookup", "registry.example", "registry.example", nil, "api", http.StatusOK, false},
		{"base host with a port", "registry.example", "Registry.Example:443", nil, "api", http.StatusOK, false},
		{"registered name reaches the agent", "registry.example", "alice.agents.example.test", nil, "agent alice.agents.example.test", http.StatusOK, true},
		{"registered name with port, case and dot", "registry.example", "ALICE.agents.example.test.:8443", nil, "agent alice.agents.example.test", http.StatusOK, true},
		{"unregistered agent-shaped name is the api", "registry.example", "bob.agents.example.test", nil, "api", http.StatusOK, true},
		{"self-managed agent's name is the api", "registry.example", "agent.example.org", nil, "api", http.StatusOK, true},
		{"any other name is the api", "registry.example", "ingress.other.example", nil, "api", http.StatusOK, true},
		{"ip literal is the api", "registry.example", "127.0.0.1:8080", nil, "api", http.StatusOK, true},
		{"ipv6 literal is the api", "registry.example", "[::1]:8080", nil, "api", http.StatusOK, true},
		{"empty host is the api", "registry.example", "", nil, "api", http.StatusOK, false},
		{"no base host looks everything up", "", "registry.example", nil, "api", http.StatusOK, true},
		{"lookup failure is 500", "registry.example", "alice.agents.example.test", errors.New("store down"), "", http.StatusInternalServerError, true},
		{"entity host reaches the entity without a lookup", "registry.example", "Agents.Example.Test:8443", nil, "entity", http.StatusOK, false},
		{"entity host beats a registered name", "registry.example", "agents.example.test", errors.New("store down"), "entity", http.StatusOK, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookup := &fakeLookup{agents: map[string]*registry.Agent{alice.FQDN: alice, self.FQDN: self}, err: tt.err}
			h := &hostRouter{
				baseHost:   tt.baseHost,
				entityHost: "agents.example.test",
				agents:     lookup,
				entity: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = io.WriteString(w, "entity")
				}),
				agent: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					a, ok := agentFrom(r.Context())
					if !ok {
						t.Error("no agent in the context of an agent-host request")
					}
					_, _ = io.WriteString(w, "agent "+a.FQDN)
				}),
				api: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if _, ok := agentFrom(r.Context()); ok {
						t.Error("an agent in the context of an API request")
					}
					_, _ = io.WriteString(w, "api")
				}),
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = tt.host
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantCode == http.StatusOK && rec.Body.String() != tt.want {
				t.Fatalf("answered by %q, want %q", rec.Body.String(), tt.want)
			}
			if looked := len(lookup.calls) > 0; looked != tt.wantLookup {
				t.Fatalf("lookup calls = %v, want a lookup %v", lookup.calls, tt.wantLookup)
			}
		})
	}
}

// TestHostRoutingThroughNew registers an agent through the API and checks
// that New's handler sends a request for the agent's name to the agent's
// handlers, which have no route for the API's paths, and sends a request
// for an unregistered name to the API.
func TestHostRoutingThroughNew(t *testing.T) {
	_, key := testAgentKey(t)
	h, _ := newTestServer(t, Deps{BaseURL: "http://registry.example"})
	created := register(t, h, "alice", key)

	tests := []struct {
		name string
		host string
		path string
		want int
	}{
		{"base host serves health", "registry.example", "/health", http.StatusOK},
		{"base host serves the api", "registry.example", "/api/v1/agent/" + created.Domain + "/status", http.StatusOK},
		{"agent host does not serve health", created.Domain, "/health", http.StatusNotFound},
		{"agent host does not serve the api", created.Domain, "/api/v1/agent/" + created.Domain + "/status", http.StatusNotFound},
		{"agent host with a port", created.Domain + ":443", "/health", http.StatusNotFound},
		{"unregistered agent-shaped host is the api", "bob." + testZone, "/health", http.StatusOK},
		{"any other host is the api", "ingress.other.example", "/health", http.StatusOK},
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

func TestAgentFromEmptyContext(t *testing.T) {
	if _, ok := agentFrom(t.Context()); ok {
		t.Fatal("agentFrom found an agent in an empty context")
	}
}
