package server

import (
	"crypto/ed25519"
	"crypto/sha256"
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
	resp := serveOn(t, h, host, operationalKeyPath)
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
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	sent := publicJWK(t)
	resp := create(t, h, `{"managed":true,"public_key":`+string(sent)+`}`)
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
			assert.Equal(t, operationalKeyCacheControl, resp.Header.Get("Cache-Control"))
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

	t.Run("HEAD is answered like GET", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodHead, operationalKeyPath, nil)
		req.Host = fqdn
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	})
}

// TestOperationalKeyDocumentCompletesKey checks that a key registered
// without a kid is served with its RFC 7638 thumbprint as kid, and one
// without an alg with EdDSA, so the document carries what the draft
// requires whatever the agent sent.
func TestOperationalKeyDocumentCompletesKey(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	x := base64.RawURLEncoding.EncodeToString(pub)
	resp := create(t, h, `{"managed":true,"domain":"bare.agents.example.test","public_key":{"kty":"OKP","crv":"Ed25519","x":"`+x+`"}}`)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	thumbprint := base64.RawURLEncoding.EncodeToString(sum[:])

	_, key, members := fetchJWKS(t, h, "bare.agents.example.test")
	assert.Equal(t, thumbprint, members["kid"], "the kid is the RFC 7638 thumbprint")
	assert.Equal(t, thumbprint, key.Kid())
	got, err := key.Thumbprint()
	require.NoError(t, err)
	assert.Equal(t, got, key.Kid(), "dnsid-go computes the same thumbprint")
	assert.Equal(t, "EdDSA", members["alg"])
	assert.Equal(t, x, members["x"])
	assert.NotContains(t, members, "use", "a use the agent did not send is not added")
}

// TestOperationalKeyDocumentInEveryState checks the document is served
// whatever state the agent is in today: nothing over HTTP can revoke or
// retire an agent yet, and what those hosts answer is slice 5's.
func TestOperationalKeyDocumentInEveryState(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	resp := create(t, h, `{"managed":true,"domain":"alice.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	const fqdn = "alice.agents.example.test"

	fetchJWKS(t, h, fqdn) // PROVISIONING

	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t0))
	require.NoError(t, store.UpdateAgent(t.Context(), agent))
	fetchJWKS(t, h, fqdn) // ACTIVE

	require.NoError(t, agent.Revoke("keyCompromise", t0))
	require.NoError(t, store.UpdateAgent(t.Context(), agent))
	fetchJWKS(t, h, fqdn) // REVOKED, until slice 5 says otherwise
}

// TestOperationalKeyDocumentRefusals checks the paths around the
// document: the document on an unknown host is the host router's 404,
// another path on the agent's host is the agent handler's 404, the
// document is not on the API's hosts, and it is read with GET only.
func TestOperationalKeyDocumentRefusals(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	fqdn := registerAgent(t, h)

	t.Run("unknown host", func(t *testing.T) {
		resp := serveOn(t, h, "no-such-agent.agents.example.test", operationalKeyPath)
		defer resp.Body.Close()
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		body := decodeError(t, resp)
		assert.Equal(t, "not_found", body.Error)
		assert.Equal(t, `no agent is registered as "no-such-agent.agents.example.test"`, body.Message)
	})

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
		resp := serveOn(t, h, "localhost", operationalKeyPath)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "the API's mux has no such route")
	})

	t.Run("POST is not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, operationalKeyPath, nil)
		req.Host = fqdn
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		defer resp.Body.Close()
		require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
		assert.Equal(t, "GET, HEAD", resp.Header.Get("Allow"))
		assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
		assert.Equal(t, "method_not_allowed", decodeError(t, resp).Error)
	})
}
