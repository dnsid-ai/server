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
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// ask calls the ask route on srv as Caddy's permission module does: GET
// with the name in the domain query parameter.
func ask(t *testing.T, srv *httptest.Server, domain string) *http.Response {
	t.Helper()
	resp, err := srv.Client().Get(srv.URL + "/tls-ask?domain=" + url.QueryEscape(domain))
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// TestTLSAsk is the ask route's done-when check: an ACTIVE agent's name
// and the registry's own hosts are 200 with no body, and every other
// name, in any other state or unknown, is 404 not_found, each answer
// uncacheable.
func TestTLSAsk(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	fqdn := registerAgent(t, h)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	refused := func(t *testing.T, domain string) {
		t.Helper()
		resp := ask(t, srv, domain)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, domain)
		assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		assert.Equal(t, "not_found", decodeError(t, resp).Error)
	}
	setState := func(t *testing.T, move func(*registry.Agent) error) {
		t.Helper()
		agent, err := store.GetAgent(t.Context(), fqdn)
		require.NoError(t, err)
		require.NoError(t, move(agent))
		require.NoError(t, store.UpdateAgent(t.Context(), agent))
	}

	t.Run("unknown name", func(t *testing.T) {
		refused(t, "no-such-agent.agents.example.test")
		refused(t, "registry.example.com")
		refused(t, "not_a_name")
	})

	t.Run("PROVISIONING", func(t *testing.T) { refused(t, fqdn) })

	t.Run("the registry's own host", func(t *testing.T) {
		// The zone is the entity and the external URL's host by default.
		resp := ask(t, srv, "agents.example.test")
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	setState(t, func(a *registry.Agent) error { return a.Transition(dnsidlog.AgentStateActive, t0) })

	t.Run("ACTIVE", func(t *testing.T) {
		for _, domain := range []string{fqdn, "ABABABABABABABAB.Agents.Example.TEST."} {
			resp := ask(t, srv, domain)
			require.Equal(t, http.StatusOK, resp.StatusCode, domain)
			assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Empty(t, body)
		}
	})

	t.Run("no principal is required", func(t *testing.T) {
		bare := httptest.NewServer(New(Deps{Registry: r}))
		t.Cleanup(bare.Close)
		assert.Equal(t, http.StatusOK, ask(t, bare, fqdn).StatusCode)
	})

	t.Run("RETIRED", func(t *testing.T) {
		setState(t, func(a *registry.Agent) error { return a.Transition(dnsidlog.AgentStateRetired, t0) })
		refused(t, fqdn)
	})

	t.Run("REVOKED", func(t *testing.T) {
		other := "cdcdcdcdcdcdcdcd.agents.example.test"
		resp := create(t, h, `{"fqdn":"`+other+`","public_key":`+string(publicJWK(t))+`}`)
		resp.Body.Close()
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		agent, err := store.GetAgent(t.Context(), other)
		require.NoError(t, err)
		require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t0))
		require.NoError(t, agent.Revoke("keyCompromise", t0))
		require.NoError(t, store.UpdateAgent(t.Context(), agent))
		refused(t, other)
	})
}

// TestTLSAskRefusals checks the answers around the name: none given is
// 404, another method is 405, and a store or registry that cannot answer
// is 500, which Caddy also takes as a refusal.
func TestTLSAskRefusals(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	fqdn := registerAgent(t, h)

	t.Run("no domain", func(t *testing.T) {
		for _, path := range []string{"/tls-ask", "/tls-ask?domain=", "/tls-ask?name=" + fqdn} {
			resp := serveOn(t, h, "127.0.0.1", path)
			defer resp.Body.Close()
			require.Equal(t, http.StatusNotFound, resp.StatusCode, path)
			assert.Equal(t, "not_found", decodeError(t, resp).Error)
		}
	})

	t.Run("POST is not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/tls-ask?domain="+fqdn, nil)
		req.Host = "127.0.0.1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		defer resp.Body.Close()
		require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
		assert.Equal(t, "GET", resp.Header.Get("Allow"))
		assert.Equal(t, "method_not_allowed", decodeError(t, resp).Error)
	})

	t.Run("store failure", func(t *testing.T) {
		broken, err := newWithDefaults(t, failingStore{err: errors.New("store down")}, registry.Options{Zone: "agents.example.test"})
		require.NoError(t, err)
		resp := serveOn(t, New(Deps{Registry: broken}), "127.0.0.1", "/tls-ask?domain="+fqdn)
		defer resp.Body.Close()
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})

	t.Run("no registry", func(t *testing.T) {
		resp := serveOn(t, New(Deps{}), "127.0.0.1", "/tls-ask?domain="+fqdn)
		defer resp.Body.Close()
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})

	t.Run("not on an agent host", func(t *testing.T) {
		resp := serveOn(t, h, fqdn, "/tls-ask?domain="+fqdn)
		defer resp.Body.Close()
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		assert.Equal(t, "no such document on "+fqdn, decodeError(t, resp).Message, "the agent's own 404")
	})
}
