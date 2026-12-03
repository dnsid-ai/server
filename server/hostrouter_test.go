// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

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
// the response. Unlike serve it skips the contract check, since the
// document describes the API's hosts only.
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
	resp := create(t, h, `{"fqdn":"abababababababab.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	return "abababababababab.agents.example.test"
}

// TestHostRoutingAgentHost checks that a registered host reaches the
// agent handler, seen as its 404 on every path it does not serve rather
// than the API's answer, with no principal needed. The document it does
// serve is jwks_test.go's.
func TestHostRoutingAgentHost(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	fqdn := registerAgent(t, h)

	for name, host := range map[string]string{
		"as registered": fqdn,
		"with a port":   fqdn + ":8443",
		"upper case":    "ABABABABABABABAB.Agents.Example.TEST",
		"trailing dot":  fqdn + ".",
	} {
		t.Run(name, func(t *testing.T) {
			for _, path := range []string{"/.well-known/openid-configuration", "/health", "/v2/agent"} {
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
		resp := serveOn(t, New(Deps{Registry: r}), fqdn, "/v2/agent")
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "an agent host is public even when the API refuses everything")
		assert.Empty(t, resp.Header.Get("WWW-Authenticate"))
	})
}

// TestHostRoutingAPIHosts checks that every host that is not a
// registered agent's reaches the API, including a name under the zone
// that no agent holds: the router has no zone list to tell it from any
// other host.
func TestHostRoutingAPIHosts(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	registerAgent(t, New(Deps{Authenticator: anonymous, Registry: r}))
	h := New(Deps{Registry: r})
	hosts := map[string]string{
		"localhost":                   "localhost",
		"localhost with port":         "localhost:8080",
		"the zone apex":               "agents.example.test",
		"the zone with port":          "agents.example.test:8080",
		"above the zone":              "example.test",
		"a sibling zone":              "agents.example.com",
		"zone as a label":             "agents.example.testing",
		"IPv4 literal":                "127.0.0.1:8080",
		"IPv6 literal":                "[::1]:8080",
		"bare IPv6 literal":           "[::1]",
		"empty host":                  "",
		"not a name":                  "no_such.agents.example.test",
		"too long a label":            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.agents.example.test",
		"unknown name under the zone": "no-such-agent.agents.example.test",
		"unknown name with a port":    "no-such-agent.agents.example.test:8443",
		"unknown name in upper case":  "No-Such-Agent.Agents.Example.Test",
		"unknown name, trailing dot":  "no-such-agent.agents.example.test.",
		"deeper unknown name":         "a.b.agents.example.test",
		"only hex differs":            "abababababababac.agents.example.test",
	}
	for name, host := range hosts {
		t.Run(name, func(t *testing.T) {
			resp := serveOn(t, h, host, "/health")
			defer resp.Body.Close()
			assert.Equalf(t, http.StatusOK, resp.StatusCode, "/health on %q", host)

			resp = serveOn(t, h, host, "/v2/agent/x.agents.example.test/status")
			defer resp.Body.Close()
			assert.Equalf(t, http.StatusUnauthorized, resp.StatusCode, "the API's guard on %q", host)
		})
	}
}

// TestHostRoutingOutsideTheZone checks that the router routes by what
// the registry holds, not by its zone: an agent stored under a zone
// unrelated to the configured one still reaches the agent handler. The
// registry refuses to register such a name today, so the agent is put in
// the store directly, the way step 4.3 will put one under a second zone.
func TestHostRoutingOutsideTheZone(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	agent := registry.NewAgent("agent.other.example", t0)
	agent.Zone = "other.example"
	require.NoError(t, store.CreateAgent(t.Context(), agent))
	h := New(Deps{Authenticator: anonymous, Registry: r})

	resp := serveOn(t, h, "Agent.Other.Example:8443", "/health")
	defer resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.Equal(t, "no such document on agent.other.example", decodeError(t, resp).Message)

	resp = serveOn(t, h, "other.example", "/health")
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the agent's zone apex is no agent and reaches the API")
}

// TestHostRoutingWithoutRegistry checks that a server built with no
// registry has no zone and routes every host to the API.
func TestHostRoutingWithoutRegistry(t *testing.T) {
	h := New(Deps{Authenticator: anonymous})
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
func (f failingStore) DeleteAgent(context.Context, string, string) error  { return f.err }
func (f failingStore) GetAgent(context.Context, string) (*registry.Agent, error) {
	return nil, f.err
}
func (f failingStore) UpdateAgent(context.Context, *registry.Agent) error { return f.err }
func (f failingStore) ListAgents(context.Context, registry.ListQuery) ([]*registry.Agent, error) {
	return nil, f.err
}
func (f failingStore) InTransaction(context.Context, func(registry.Store) error) error {
	return f.err
}

// TestHostRoutingStoreFailure checks that a lookup the store cannot
// answer is 500 in the error shape and never falls through to the API.
// Every DNS name is looked up, so the failure shows on any named host;
// a host that cannot be an agent's skips the lookup and still reaches
// the API.
func TestHostRoutingStoreFailure(t *testing.T) {
	r, err := newWithDefaults(t, failingStore{err: errors.New("store down")}, registry.Options{Zone: "agents.example.test"})
	require.NoError(t, err)
	h := New(Deps{Authenticator: anonymous, Registry: r})

	for _, host := range []string{"agent.agents.example.test", "localhost", "registry.example.com"} {
		resp := serveOn(t, h, host, "/health")
		defer resp.Body.Close()
		require.Equalf(t, http.StatusInternalServerError, resp.StatusCode, "/health on %q", host)
		assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	}

	for _, host := range []string{"127.0.0.1:8080", "[::1]", "", "no_such.agents.example.test"} {
		resp := serveOn(t, h, host, "/health")
		defer resp.Body.Close()
		assert.Equalf(t, http.StatusOK, resp.StatusCode, "/health on %q needs no lookup", host)
	}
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
