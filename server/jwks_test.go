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
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

// jwkMembers decodes a JWK into its members, for checks on which are
// present and what they hold.
func jwkMembers(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var members map[string]any
	require.NoError(t, json.Unmarshal(raw, &members))
	return members
}

// fetchJWKS fetches the operational key document on host and returns the
// response and the one key it holds, read the way a relying party reads
// it, through dnsid-go.
func fetchJWKS(t *testing.T, h http.Handler, host string) (*http.Response, *dnsid.JWK, map[string]any) {
	t.Helper()
	resp := serveOn(t, h, host, registry.OperationalKeyPath)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)

	set, err := dnsid.ParseJWKS(body)
	require.NoError(t, err, "a relying party parses the document")
	key, err := set.CurrentOperationalSigningKey(dnsid.DefaultPublishProfile)
	require.NoError(t, err, "the SDK's rule for a ku document: exactly one current signing key with kid and alg")

	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(body, &doc))
	require.Len(t, doc.Keys, 1, "exactly one key")
	return resp, key, jwkMembers(t, doc.Keys[0])
}

// TestOperationalKeyDocument is the done-when check of step 3.2 on the
// server side: the document at the operational key path on a registered
// agent's host is a JSON JWKS with exactly one key, which carries the kid
// and alg the agent sent and is the key the agent registered.
func TestOperationalKeyDocument(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	sent := publicJWK(t)
	resp := create(t, h, `{"fqdn":"abababababababab.agents.example.test","public_key":`+string(sent)+`}`)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	const fqdn = "abababababababab.agents.example.test"
	sentMembers := jwkMembers(t, sent)

	for name, host := range map[string]string{
		"as registered": fqdn,
		"with a port":   fqdn + ":8443",
		"upper case":    "ABABABABABABABAB.Agents.Example.TEST",
		"trailing dot":  fqdn + ".",
	} {
		t.Run(name, func(t *testing.T) {
			resp, key, members := fetchJWKS(t, h, host)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"), "PROVISIONING")
			assert.Equal(t, sentMembers["kid"], members["kid"], "a kid the agent sent is kept")
			assert.Equal(t, sentMembers["kid"], key.Kid())
			assert.Equal(t, "EdDSA", members["alg"])
			assert.Equal(t, dnsid.JoseAlgEdDSA, key.Alg())
			assert.Equal(t, sentMembers["x"], members["x"], "the key bytes are the ones registered")
			assert.Equal(t, "sig", members["use"], "use is served as sent")
			var pub ed25519.PublicKey
			require.NoError(t, jwk.Export(key.Raw(), &pub))
			x, err := base64.RawURLEncoding.DecodeString(sentMembers["x"].(string))
			require.NoError(t, err)
			assert.Equal(t, ed25519.PublicKey(x), pub)
		})
	}

	t.Run("no principal is required", func(t *testing.T) {
		resp, _, _ := fetchJWKS(t, New(Deps{Registry: r}), fqdn)
		assert.Empty(t, resp.Header.Get("WWW-Authenticate"))
	})

	t.Run("HEAD is not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodHead, registry.OperationalKeyPath, nil)
		req.Host = fqdn
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
		assert.Equal(t, "GET", rec.Header().Get("Allow"))
	})
}

// TestOperationalKeyDocumentCompletesKey checks that a key registered
// without a kid is served with its RFC 7638 thumbprint as kid, and one
// without an alg with EdDSA, so the document carries what the draft
// requires whatever the agent sent.
func TestOperationalKeyDocumentCompletesKey(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	bare := testkeys.JWK(t, "ed25519-bare")
	resp := create(t, h, `{"fqdn":"bare.agents.example.test","public_key":`+string(bare)+`}`)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	thumbprint := testkeys.Thumbprint(t, "ed25519-bare")

	_, key, members := fetchJWKS(t, h, "bare.agents.example.test")
	assert.Equal(t, thumbprint, members["kid"], "the kid is the RFC 7638 thumbprint")
	assert.Equal(t, thumbprint, key.Kid())
	got, err := key.Thumbprint()
	require.NoError(t, err)
	assert.Equal(t, got, key.Kid(), "dnsid-go computes the same thumbprint")
	assert.Equal(t, "EdDSA", members["alg"])
	assert.Equal(t, jwkMembers(t, bare)["x"], members["x"])
	assert.NotContains(t, members, "use", "a use the agent did not send is not added")
}

// TestOperationalKeyDocumentByState checks the key is served in
// PROVISIONING, ACTIVE and RETIRED with the status document's
// Cache-Control, and that a REVOKED agent's document is a 410 tombstone
// in JSON naming the specification's reason, cacheable for five minutes.
func TestOperationalKeyDocumentByState(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	resp := create(t, h, `{"fqdn":"alice.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	const fqdn = "alice.agents.example.test"

	resp, _, _ = fetchJWKS(t, h, fqdn)
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"), "PROVISIONING")

	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t0))
	require.NoError(t, store.UpdateAgent(t.Context(), agent))
	resp, _, _ = fetchJWKS(t, h, fqdn)
	assert.Equal(t, "no-cache", resp.Header.Get("Cache-Control"), "ACTIVE: a revoke is seen at once")

	retired := *agent
	require.NoError(t, retired.Transition(dnsidlog.AgentStateRetired, t0))
	require.NoError(t, store.UpdateAgent(t.Context(), &retired))
	resp, _, _ = fetchJWKS(t, h, fqdn) // RETIRED: the key stays for historical verification
	assert.Equal(t, "public, max-age=300", resp.Header.Get("Cache-Control"), "RETIRED")
	require.NoError(t, store.UpdateAgent(t.Context(), agent))

	require.NoError(t, agent.Revoke("keyCompromise", t0))
	require.NoError(t, store.UpdateAgent(t.Context(), agent))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+fqdn+"/.well-known/jwks.json", nil))
	assert.Equal(t, http.StatusGone, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.Equal(t, "public, max-age=300", rec.Header().Get("Cache-Control"))
	assert.JSONEq(t, `{"status":"revoked","reason":"keyCompromise"}`, rec.Body.String())
}

// TestOperationalKeyDocumentRefusals checks the paths around the
// document: another path on the agent's host is the agent handler's 404,
// the document is not on the API's hosts, an unregistered name under the
// zone among them, and it is read with GET only.
func TestOperationalKeyDocumentRefusals(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	fqdn := registerAgent(t, h)

	t.Run("another path on the agent host", func(t *testing.T) {
		for _, path := range []string{"/.well-known/jwks.json/", "/.well-known/jwks", "/jwks.json", "/"} {
			resp := serveOn(t, h, fqdn, path)
			defer resp.Body.Close()
			require.Equalf(t, http.StatusNotFound, resp.StatusCode, "%s", path)
			body := decodeError(t, resp)
			assert.Equal(t, "not_found", body.Error)
			assert.Equal(t, "no such document on "+fqdn, body.Message)
		}
	})

	t.Run("not on the API host", func(t *testing.T) {
		for _, host := range []string{"localhost", "no-such-agent.agents.example.test"} {
			resp := serveOn(t, h, host, registry.OperationalKeyPath)
			defer resp.Body.Close()
			assert.Equalf(t, http.StatusNotFound, resp.StatusCode, "the API's mux has no such route for %q", host)
			assert.NotEqualf(t, "application/json", resp.Header.Get("Content-Type"), "%q got a JSON answer, want the API mux's", host)
		}
	})

	t.Run("POST is not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, registry.OperationalKeyPath, nil)
		req.Host = fqdn
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		defer resp.Body.Close()
		require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
		assert.Equal(t, "GET", resp.Header.Get("Allow"))
		assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
		assert.Equal(t, "method_not_allowed", decodeError(t, resp).Error)
	})
}
