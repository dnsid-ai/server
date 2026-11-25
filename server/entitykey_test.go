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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	signerfile "github.com/dnsid-ai/server/components/signer/file"
	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

// fixtureSigner is a file signer over the ed25519-a-private fixture, so
// the served key is known.
func fixtureSigner(t *testing.T) *signerfile.Signer {
	t.Helper()
	return fileSigner(t, "ed25519-a-private")
}

// fileSigner is a file signer over the named private fixture.
func fileSigner(t *testing.T, name string) *signerfile.Signer {
	t.Helper()
	path := filepath.Join(t.TempDir(), "entity.jwk")
	require.NoError(t, os.WriteFile(path, testkeys.JWK(t, name), 0o600))
	s, err := signerfile.Open(path)
	require.NoError(t, err)
	return s
}

// newRegistryWithSigner is newRegistry with the entity key and external URL
// the test chooses.
func newRegistryWithSigner(t *testing.T, zone, entity, externalURL string, signer registry.EntitySigner) *registry.Registry {
	t.Helper()
	store, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	r, err := newWithDefaults(t, store, registry.Options{
		Zone:        zone,
		Entity:      entity,
		ExternalURL: externalURL,
		Signer:      signer,
		Now:         func() time.Time { return t0 },
		Rand:        strings.NewReader(strings.Repeat("\xab", 1024)),
	})
	require.NoError(t, err)
	return r
}

// fetchEntityJWKS fetches the entity key document on host and returns
// the response and the one key it holds, read through dnsid-go and
// accepted by its rule for the record-signing key.
func fetchEntityJWKS(t *testing.T, h http.Handler, host string) (*http.Response, *dnsid.JWK) {
	t.Helper()
	resp := serveOn(t, h, host, registry.EntityKeyPath)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	set, err := dnsid.ParseJWKS(body)
	require.NoError(t, err, "a relying party parses the document")
	key, err := set.CurrentRecordSigningKey(dnsid.DefaultPublishProfile)
	require.NoError(t, err, "dnsid-go's rule for an ek document: exactly one signing key with kid and alg")
	require.Len(t, set.SigningKeys(), 1)
	return resp, key
}

// TestEntityKeyDocument is the done-when check of step 4.1 on the server
// side: the document at the entity key path on the entity's host, the
// zone apex and the API's own host is a JSON JWKS with exactly one key,
// the signer's, with its thumbprint as kid and EdDSA as alg.
func TestEntityKeyDocument(t *testing.T) {
	signer := fixtureSigner(t)
	r := newRegistryWithSigner(t, "agents.example.test", "example.test", "https://registry.example.test", signer)
	h := New(Deps{Authenticator: anonymous, Registry: r})
	thumbprint := testkeys.Thumbprint(t, "ed25519-a")

	for name, host := range map[string]string{
		"the entity":            "example.test",
		"the entity with port":  "example.test:443",
		"the entity upper case": "Example.TEST.",
		"the zone apex":         "agents.example.test",
		"the API host":          "registry.example.test",
		"localhost":             "localhost",
	} {
		t.Run(name, func(t *testing.T) {
			resp, key := fetchEntityJWKS(t, h, host)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Equal(t, keyDocumentCacheControl, resp.Header.Get("Cache-Control"))
			assert.Equal(t, thumbprint, key.Kid())
			assert.Equal(t, dnsid.JoseAlgEdDSA, key.Alg())
			assert.Equal(t, testkeys.Public(t, "ed25519-a"), testPublicOf(t, key))
			assert.Empty(t, resp.Header.Get("WWW-Authenticate"), "no principal is required")
		})
	}

	t.Run("HEAD is not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodHead, registry.EntityKeyPath, nil)
		req.Host = "example.test"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
		assert.Equal(t, "GET", rec.Header().Get("Allow"))
	})

	t.Run("POST is not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, registry.EntityKeyPath, nil)
		req.Host = "example.test"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		defer resp.Body.Close()
		require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
		assert.Equal(t, "GET", resp.Header.Get("Allow"))
		assert.Equal(t, "method_not_allowed", decodeError(t, resp).Error)
	})

	t.Run("not on an agent host", func(t *testing.T) {
		// The agent's key is the ed25519-b fixture, since the entity key is ed25519-a.
		created := create(t, h, `{"managed":true,"public_key":`+string(testkeys.JWK(t, "ed25519-b"))+`}`)
		created.Body.Close()
		require.Equal(t, http.StatusCreated, created.StatusCode)
		fqdn := "abababababababab.agents.example.test"
		resp := serveOn(t, h, fqdn, registry.EntityKeyPath)
		defer resp.Body.Close()
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		body := decodeError(t, resp)
		assert.Equal(t, "not_found", body.Error)
		assert.Equal(t, "no such document on "+fqdn, body.Message)
	})

	t.Run("without a registry", func(t *testing.T) {
		resp := serveOn(t, New(Deps{Authenticator: anonymous}), "example.test", registry.EntityKeyPath)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	})
}

// TestEntityKeyIsNotTheOperationalKey checks the two-key rule from the
// relying party's side: the entity key differs from a registered agent's
// operational key.
func TestEntityKeyIsNotTheOperationalKey(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	fqdn := registerAgent(t, h)
	_, entity := fetchEntityJWKS(t, h, "agents.example.test")
	_, operational, _ := fetchJWKS(t, h, fqdn)
	assert.NotEqual(t, operational.Kid(), entity.Kid())
}

// testPublicOf returns the Ed25519 public key a parsed JWK holds.
func testPublicOf(t *testing.T, key *dnsid.JWK) ed25519.PublicKey {
	t.Helper()
	raw, err := json.Marshal(key.Raw())
	require.NoError(t, err)
	members := jwkMembers(t, raw)
	return testkeys.PublicFromX(t, members["x"].(string))
}
