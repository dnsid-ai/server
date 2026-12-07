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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/testkeys"
)

// rotationBody is a prepare request naming previous and sending the
// fixture key of that name.
func rotationBody(t *testing.T, previous, key string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"previous_key_id": previous, "public_key": testkeys.JWK(t, key)})
	require.NoError(t, err)
	return body
}

// postRotation posts the key rotation prepare route for fqdn with body
// and returns the response with its body read, checked against the
// contract.
func postRotation(t *testing.T, h http.Handler, fqdn string, body []byte) (*http.Response, []byte) {
	t.Helper()
	return postEntry(t, h, fqdn, "prepare/key-rotation", body)
}

// TestPrepareKeyRotationRoute: an ACTIVE agent gets 200 with the
// KEY_ROTATION entry's bytes, never cached and with no log reference
// header, and the agent's status is unchanged.
func TestPrepareKeyRotationRoute(t *testing.T) {
	l := openTLog(t)
	h, r, _ := issuanceServer(t, l)
	activateAgent(t, h, r)
	before := agentStatus(t, h)

	resp, body := postRotation(t, h, issuanceFQDN, rotationBody(t, testkeys.Thumbprint(t, "ed25519-a"), "ed25519-c"))
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	lr := entryLR(t, body)
	assert.Equal(t, before.Record.Lr, lr)
	client, err := c2sptlog.New(lr)
	require.NoError(t, err)
	prepared, err := client.ParsePreparedEvent(body)
	require.NoError(t, err, "dnsid-go accepts the body as a prepared entry")
	event, err := prepared.Event()
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.LogEventKeyRotation, event.Type)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), event.PreviousOperationalThumbprint)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-c"), event.NewOperationalThumbprint)
	assert.Equal(t, before, agentStatus(t, h), "the status is unchanged")
	req := httptest.NewRequest(http.MethodGet, "/v2/agent/"+issuanceFQDN+"/prepare/key-rotation", nil)
	req.Host = "registry.example.test"
	got := serve(t, h, req)
	defer got.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, got.StatusCode)
}

// TestPrepareKeyRotationRefused maps each refusal to its status and code.
func TestPrepareKeyRotationRefused(t *testing.T) {
	current := testkeys.Thumbprint(t, "ed25519-a")
	cases := []struct {
		name     string
		active   bool
		fqdn     string
		body     []byte
		status   int
		code     string
		contains string
	}{
		{name: "not active", body: rotationBody(t, current, "ed25519-c"), status: http.StatusConflict, code: "wrong_state", contains: "PROVISIONING"},
		{name: "another previous key", active: true, body: rotationBody(t, testkeys.Thumbprint(t, "ed25519-b"), "ed25519-c"), status: http.StatusConflict, code: "wrong_state", contains: "the key the ku document serves"},
		{name: "the current key", active: true, body: rotationBody(t, current, "ed25519-a"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "X25519", active: true, body: rotationBody(t, current, "x25519"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "P-256", active: true, body: rotationBody(t, current, "p256"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "a private key", active: true, body: rotationBody(t, current, "ed25519-c-private"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "unknown name", fqdn: "cdcdcdcdcdcdcdcd.agents.example.test", body: rotationBody(t, current, "ed25519-c"), status: http.StatusNotFound, code: "not_found"},
		{name: "no public_key", active: true, body: []byte(`{"previous_key_id":"` + current + `"}`), status: http.StatusBadRequest, code: "bad_request"},
		{name: "no previous_key_id", active: true, body: []byte(`{"public_key":` + string(testkeys.JWK(t, "ed25519-c")) + `}`), status: http.StatusBadRequest, code: "bad_request"},
		{name: "public_key not an object", active: true, body: []byte(`{"previous_key_id":"` + current + `","public_key":"` + base64.RawURLEncoding.EncodeToString(testkeys.JWK(t, "ed25519-c")) + `"}`), status: http.StatusBadRequest, code: "bad_request"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, r, _ := issuanceServer(t, openTLog(t))
			if c.active {
				activateAgent(t, h, r)
			}
			fqdn := issuanceFQDN
			if c.fqdn != "" {
				fqdn = c.fqdn
			}
			resp, body := postRotation(t, h, fqdn, c.body)
			require.Equalf(t, c.status, resp.StatusCode, "body: %s", body)
			got := errorBody(t, body)
			assert.Equal(t, c.code, got.Error)
			assert.Contains(t, got.Message, c.contains)
		})
	}
}

// fixtureProvider is a key provider over the private fixture of that name.
func fixtureProvider(t *testing.T, name string) *dnsid.LocalKeyProvider {
	t.Helper()
	path := filepath.Join(t.TempDir(), name+".json")
	require.NoError(t, os.WriteFile(path, testkeys.JWK(t, name), 0o600))
	kp, err := dnsid.NewLocalKeyProvider(path)
	require.NoError(t, err)
	return kp
}

// signedRotation prepares the active agent's rotation from ed25519-a to
// ed25519-c through the route and signs it with signRotation.
func signedRotation(t *testing.T, h http.Handler, previous, next string, edit func(*dnsidlog.LogEvent, *c2sptlog.Chain)) []byte {
	t.Helper()
	resp, prepared := postRotation(t, h, issuanceFQDN, rotationBody(t, testkeys.Thumbprint(t, "ed25519-a"), "ed25519-c"))
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", prepared)
	return signRotation(t, prepared, previous, next, edit)
}

// signRotation signs a prepared KEY_ROTATION with the private fixtures
// named, an empty name leaving its role out, after edit changes the event
// and chain.
func signRotation(t *testing.T, prepared []byte, previous, next string, edit func(*dnsidlog.LogEvent, *c2sptlog.Chain)) []byte {
	t.Helper()
	client, err := c2sptlog.New(entryLR(t, prepared))
	require.NoError(t, err)
	parsed, err := client.ParsePreparedEvent(prepared)
	require.NoError(t, err)
	event, err := parsed.Event()
	require.NoError(t, err)
	var fields struct {
		Seq  uint64 `json:"seq"`
		Prev string `json:"prev_event_id"`
		Hash string `json:"prev_state_hash"`
	}
	require.NoError(t, json.Unmarshal(prepared, &fields))
	chain := c2sptlog.Chain{Sequence: fields.Seq, PreviousEventID: fields.Prev, PreviousStateHash: fields.Hash}
	if edit != nil {
		edit(&event, &chain)
	}
	unsigned, err := client.PrepareEventWithChain(event, chain)
	require.NoError(t, err)
	if previous != "" {
		sig, err := fixtureProvider(t, previous).Sign(unsigned.SignedBytes())
		require.NoError(t, err)
		event.PreviousOperationalKid, event.PreviousOperationalSignature = sig.Kid, base64.RawURLEncoding.EncodeToString(sig.Signature)
	}
	if next != "" {
		sig, err := fixtureProvider(t, next).Sign(unsigned.SignedBytes())
		require.NoError(t, err)
		event.NewOperationalKid, event.NewOperationalSignature = sig.Kid, base64.RawURLEncoding.EncodeToString(sig.Signature)
	}
	signed, err := client.PrepareEventWithChain(event, chain)
	require.NoError(t, err)
	raw, err := signed.Bytes()
	require.NoError(t, err)
	return raw
}
