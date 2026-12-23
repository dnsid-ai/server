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
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// fetchStatus fetches the status document for fqdn on host and returns
// the response, the document read the way a relying party reads it,
// through dnsid-go, and its members as served.
func fetchStatus(t *testing.T, h http.Handler, host, fqdn string) (*http.Response, dnsid.AgentStatus, map[string]any) {
	t.Helper()
	resp := serveOn(t, h, host, registry.StatusDocumentPath+fqdn)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var doc dnsid.AgentStatus
	require.NoError(t, json.Unmarshal(body, &doc), "a relying party decodes the document")
	require.NoError(t, doc.Validate(), "the SDK's rule for a su document")
	var members map[string]any
	require.NoError(t, json.Unmarshal(body, &members))
	return resp, doc, members
}

// TestStatusService is the done-when check of step 4.5 on the server
// side: the document at the status document path names the agent's spec
// state and its last transition, carries the reason only once the agent
// is REVOKED, is revalidated on every use while ACTIVE and is cacheable
// once the agent is RETIRED or REVOKED.
func TestStatusService(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	fqdn := registerAgent(t, h)

	for name, host := range map[string]string{
		"on the API host":  "registry.example.com",
		"on the zone apex": "agents.example.test",
		"with a port":      "agents.example.test:8443",
	} {
		t.Run("PROVISIONING "+name, func(t *testing.T) {
			resp, doc, members := fetchStatus(t, h, host, fqdn)
			assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
			assert.Equal(t, dnsid.AgentStateProvisioning, doc.State)
			assert.True(t, doc.LastTransitionAt.Equal(t0), "lastTransitionAt is the transition into PROVISIONING")
			assert.Equal(t, t0.Format(time.RFC3339), members["lastTransitionAt"], "RFC 3339")
			assert.NotContains(t, members, "revocationReason")
			assert.Len(t, members, 2, "nothing but state and lastTransitionAt")
		})
	}

	t.Run("no principal is required", func(t *testing.T) {
		resp, _, _ := fetchStatus(t, New(Deps{Registry: r}), "registry.example.com", fqdn)
		assert.Empty(t, resp.Header.Get("WWW-Authenticate"))
	})

	t.Run("the name is normalised", func(t *testing.T) {
		_, doc, _ := fetchStatus(t, h, "registry.example.com", "ABABABABABABABAB.Agents.Example.TEST.")
		assert.Equal(t, dnsid.AgentStateProvisioning, doc.State)
	})

	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	t1 := t0.Add(time.Hour)
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t1))
	require.NoError(t, store.UpdateAgent(t.Context(), agent))

	t.Run("ACTIVE", func(t *testing.T) {
		resp, doc, members := fetchStatus(t, h, "registry.example.com", fqdn)
		assert.Equal(t, "no-cache", resp.Header.Get("Cache-Control"), "a revoke is seen at once")
		assert.Equal(t, dnsid.AgentStateActive, doc.State)
		assert.True(t, doc.LastTransitionAt.Equal(t1), "lastTransitionAt moves with the transition")
		assert.NotContains(t, members, "revocationReason")
	})

	retired := *agent
	require.NoError(t, retired.Transition(dnsidlog.AgentStateRetired, t1))
	require.NoError(t, store.UpdateAgent(t.Context(), &retired))

	t.Run("RETIRED", func(t *testing.T) {
		resp, doc, members := fetchStatus(t, h, "registry.example.com", fqdn)
		assert.Equal(t, "public, max-age=300", resp.Header.Get("Cache-Control"))
		assert.Equal(t, dnsid.AgentStateRetired, doc.State)
		assert.NotContains(t, members, "revocationReason")
	})
	require.NoError(t, store.UpdateAgent(t.Context(), agent))

	t2 := t1.Add(time.Hour)
	require.NoError(t, agent.Revoke("keyCompromise", t2))
	require.NoError(t, store.UpdateAgent(t.Context(), agent))

	t.Run("REVOKED", func(t *testing.T) {
		resp, doc, members := fetchStatus(t, h, "registry.example.com", fqdn)
		assert.Equal(t, "public, max-age=300", resp.Header.Get("Cache-Control"))
		assert.Equal(t, dnsid.AgentStateRevoked, doc.State)
		assert.True(t, doc.LastTransitionAt.Equal(t2))
		assert.Equal(t, "keyCompromise", doc.RevocationReason, "the reason is the stored one")
		assert.Len(t, members, 3)
	})

	t.Run("HEAD is not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodHead, registry.StatusDocumentPath+fqdn, nil)
		req.Host = "registry.example.com"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
		assert.Equal(t, "GET", rec.Header().Get("Allow"))
	})
}

// TestStatusServiceCacheControl pins the rule by state: no-store while
// the agent is in motion, no-cache while ACTIVE, five minutes once terminal.
func TestStatusServiceCacheControl(t *testing.T) {
	for state, want := range map[dnsidlog.AgentState]string{
		dnsidlog.AgentStatePending:      "no-store",
		dnsidlog.AgentStateProvisioning: "no-store",
		dnsidlog.AgentStateVerifying:    "no-store",
		dnsidlog.AgentStateActive:       "no-cache",
		dnsidlog.AgentStateRetired:      "public, max-age=300",
		dnsidlog.AgentStateRevoked:      "public, max-age=300",
	} {
		assert.Equal(t, want, statusCacheControl(state), string(state))
	}
}

// TestStatusServiceRefusals checks the paths around the document: a name
// no agent holds or that is not a name is 404 not_found, another method
// is 405, a store the registry cannot read is 500, and the path on a
// registered agent's host is the agent handler's 404, since the document
// lives on the API.
func TestStatusServiceRefusals(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	fqdn := registerAgent(t, h)

	t.Run("unknown or invalid name", func(t *testing.T) {
		for _, name := range []string{"no-such-agent.agents.example.test", "no-such-agent.invalid", "not_a_name", "-.test"} {
			resp := serveOn(t, h, "registry.example.com", registry.StatusDocumentPath+name)
			defer resp.Body.Close()
			require.Equalf(t, http.StatusNotFound, resp.StatusCode, "%s", name)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			body := decodeError(t, resp)
			assert.Equal(t, "not_found", body.Error)
			assert.Contains(t, body.Message, name)
		}
	})

	t.Run("no name", func(t *testing.T) {
		resp := serveOn(t, h, "registry.example.com", registry.StatusDocumentPath)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "the API mux has no such route")
	})

	t.Run("POST is not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, registry.StatusDocumentPath+fqdn, nil)
		req.Host = "registry.example.com"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		defer resp.Body.Close()
		require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
		assert.Equal(t, "GET", resp.Header.Get("Allow"))
		assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
		assert.Equal(t, "method_not_allowed", decodeError(t, resp).Error)
	})

	t.Run("store failure", func(t *testing.T) {
		broken, err := newWithDefaults(t, failingStore{err: errors.New("store down")}, registry.Options{Zone: "agents.example.test"})
		require.NoError(t, err)
		// An IP literal skips the host lookup, so the failure is the
		// handler's own.
		resp := serveOn(t, New(Deps{Authenticator: anonymous, Registry: broken}), "127.0.0.1", registry.StatusDocumentPath+fqdn)
		defer resp.Body.Close()
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})

	t.Run("no registry", func(t *testing.T) {
		resp := serveOn(t, New(Deps{Authenticator: anonymous}), "registry.example.com", registry.StatusDocumentPath+fqdn)
		defer resp.Body.Close()
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})

	t.Run("not on the agent host", func(t *testing.T) {
		resp := serveOn(t, h, fqdn, registry.StatusDocumentPath+fqdn)
		defer resp.Body.Close()
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		body := decodeError(t, resp)
		assert.Equal(t, "not_found", body.Error)
		assert.Equal(t, "no such document on "+fqdn, body.Message)
	})
}
