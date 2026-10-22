package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// serveOn runs a request for path on host through handler and returns
// the response. It does not check the response against the contract the
// way serve does: the document describes the API's hosts, and a request
// on an agent's host is answered by the agent handler, which the document
// does not know.
func serveOn(t *testing.T, handler http.Handler, host, path string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = host
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Result()
}

// registerAgent registers an agent through the create route and returns
// its name.
func registerAgent(t *testing.T, h http.Handler) string {
	t.Helper()
	resp := create(t, h, `{"managed":true,"public_key":`+string(publicJWK(t))+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	return "abababababababab.agents.example.test"
}

// TestHostRoutingAgentHost is the done-when check of step 3.1 on the
// registered side: a request on a registered agent's host reaches the
// agent handler, observable in this step as the agent handler's 404 on
// every path rather than the API's answer, and the agent handler needs no
// principal.
func TestHostRoutingAgentHost(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	fqdn := registerAgent(t, h)

	for name, host := range map[string]string{
		"as registered": fqdn,
		"with a port":   fqdn + ":8443",
		"upper case":    "ABABABABABABABAB.Agents.Example.TEST",
		"trailing dot":  fqdn + ".",
	} {
		t.Run(name, func(t *testing.T) {
			for _, path := range []string{"/.well-known/jwks.json", "/health", "/api/v1/agent"} {
				resp := serveOn(t, h, host, path)
				defer resp.Body.Close()
				require.Equalf(t, http.StatusNotFound, resp.StatusCode, "%s on %s", path, host)
				assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
				body := decodeError(t, resp)
				assert.Equal(t, "not_found", body.Error)
				assert.Equalf(t, "no such document on "+fqdn, body.Message, "%s on %s", path, host)
			}
		})
	}

	t.Run("no principal is required", func(t *testing.T) {
		resp := serveOn(t, New(Deps{Registry: r}), fqdn, "/api/v1/agent")
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "an agent host is public even when the API refuses everything")
		assert.Empty(t, resp.Header.Get("WWW-Authenticate"))
	})
}

// TestHostRoutingUnknownHost is the other half of the done-when check: a
// name under the zone that the registry does not hold is 404 in the
// contract's error shape, with a message that names the host and differs
// from the agent handler's.
func TestHostRoutingUnknownHost(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	registerAgent(t, h)

	for name, tc := range map[string]struct{ host, named string }{
		"unknown name":     {"no-such-agent.agents.example.test", "no-such-agent.agents.example.test"},
		"with a port":      {"no-such-agent.agents.example.test:8443", "no-such-agent.agents.example.test"},
		"upper case":       {"No-Such-Agent.Agents.Example.Test", "no-such-agent.agents.example.test"},
		"trailing dot":     {"no-such-agent.agents.example.test.", "no-such-agent.agents.example.test"},
		"deeper name":      {"a.b.agents.example.test", "a.b.agents.example.test"},
		"only hex differs": {"abababababababac.agents.example.test", "abababababababac.agents.example.test"},
	} {
		t.Run(name, func(t *testing.T) {
			resp := serveOn(t, h, tc.host, "/health")
			defer resp.Body.Close()
			require.Equal(t, http.StatusNotFound, resp.StatusCode)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			body := decodeError(t, resp)
			assert.Equal(t, "not_found", body.Error)
			assert.Equal(t, "no agent is registered as \""+tc.named+"\"", body.Message, "the message names the normalised host")
		})
	}
}

// TestHostRoutingAPIHosts checks that every host that does not name an
// agent reaches the API as before: health answers 200 and the API's
// routes keep their guard.
func TestHostRoutingAPIHosts(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Registry: r})
	hosts := map[string]string{
		"localhost":           "localhost",
		"localhost with port": "localhost:8080",
		"the zone apex":       "agents.example.test",
		"the zone with port":  "agents.example.test:8080",
		"above the zone":      "example.test",
		"a sibling zone":      "agents.example.com",
		"zone as a label":     "agents.example.testing",
		"IPv4 literal":        "127.0.0.1:8080",
		"IPv6 literal":        "[::1]:8080",
		"bare IPv6 literal":   "[::1]",
		"empty host":          "",
		"not a name":          "no_such.agents.example.test",
		"too long a label":    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.agents.example.test",
	}
	for name, host := range hosts {
		t.Run(name, func(t *testing.T) {
			resp := serveOn(t, h, host, "/health")
			defer resp.Body.Close()
			assert.Equalf(t, http.StatusOK, resp.StatusCode, "/health on %q", host)

			resp = serveOn(t, h, host, "/api/v1/agent/x.agents.example.test/status")
			defer resp.Body.Close()
			assert.Equalf(t, http.StatusUnauthorized, resp.StatusCode, "the API's guard on %q", host)
		})
	}
}

// TestHostRoutingWithoutRegistry checks that a server built with no
// registry has no zone and routes every host to the API.
func TestHostRoutingWithoutRegistry(t *testing.T) {
	h := New(Deps{Authenticator: Anonymous{}})
	for _, host := range []string{"agent.agents.example.test", "localhost"} {
		resp := serveOn(t, h, host, "/health")
		defer resp.Body.Close()
		assert.Equalf(t, http.StatusOK, resp.StatusCode, "/health on %q", host)
	}
}

// failingStore is a Store whose every call fails, for the lookup that
// cannot be answered.
type failingStore struct{ err error }

func (f failingStore) CreateAgent(context.Context, *registry.Agent) error { return f.err }
func (f failingStore) GetAgent(context.Context, string) (*registry.Agent, error) {
	return nil, f.err
}
func (f failingStore) UpdateAgent(context.Context, *registry.Agent) error { return f.err }
func (f failingStore) ListAgents(context.Context) ([]*registry.Agent, error) {
	return nil, f.err
}
func (f failingStore) InTransaction(context.Context, func(registry.Store) error) error {
	return f.err
}

// TestHostRoutingStoreFailure checks that a lookup the store cannot
// answer is 500 in the error shape and never falls through to the API.
func TestHostRoutingStoreFailure(t *testing.T) {
	r, err := registry.New(failingStore{err: errors.New("store down")}, registry.Options{Zone: "agents.example.test"})
	require.NoError(t, err)
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})

	resp := serveOn(t, h, "agent.agents.example.test", "/health")
	defer resp.Body.Close()
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "internal", decodeError(t, resp).Error)

	resp = serveOn(t, h, "localhost", "/health")
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the API does not need the store for health")
}

// TestAgentFrom checks the context the agent handler runs with.
func TestAgentFrom(t *testing.T) {
	_, ok := agentFrom(t.Context())
	assert.False(t, ok, "no agent outside the host router")
	agent := registry.NewAgent("a.agents.example.test", t0)
	got, ok := agentFrom(withAgent(t.Context(), agent))
	require.True(t, ok)
	assert.Same(t, agent, got)
}
