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
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// rotationQuery is a prepare query naming previous and sending the
// fixture key of that name.
func rotationQuery(t *testing.T, previous, key string) url.Values {
	t.Helper()
	return url.Values{"previous_key_id": {previous}, "public_key": {base64.RawURLEncoding.EncodeToString(testkeys.JWK(t, key))}}
}

// getRotation reads the key rotation prepare route for fqdn with query
// and returns the response with its body read, checked against the
// contract.
func getRotation(t *testing.T, h http.Handler, fqdn string, query url.Values) (*http.Response, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v2/agent/"+fqdn+"/prepare/key-rotation?"+query.Encode(), nil)
	req.Host = "registry.example.test"
	resp := serve(t, h, req)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, raw
}

// TestPrepareKeyRotationRoute: an ACTIVE agent gets 200 with the
// KEY_ROTATION entry's bytes, never cached and with no log reference
// header, and the agent's status is unchanged.
func TestPrepareKeyRotationRoute(t *testing.T) {
	l := openTLog(t)
	h, r, _ := issuanceServer(t, l)
	activateAgent(t, h, r)
	before := agentStatus(t, h)

	resp, body := getRotation(t, h, issuanceFQDN, rotationQuery(t, testkeys.Thumbprint(t, "ed25519-a"), "ed25519-c"))
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	lr := entryLR(t, body)
	assert.Equal(t, before.PublicationConfig.LogRef, lr)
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
	resp, body = postEntry(t, h, issuanceFQDN, "prepare/key-rotation", nil)
	assert.Equalf(t, http.StatusMethodNotAllowed, resp.StatusCode, "body: %s", body)
}

// TestPrepareKeyRotationRefused maps each refusal to its status and code.
func TestPrepareKeyRotationRefused(t *testing.T) {
	current := testkeys.Thumbprint(t, "ed25519-a")
	cases := []struct {
		name     string
		active   bool
		fqdn     string
		query    url.Values
		status   int
		code     string
		contains string
	}{
		{name: "not active", query: rotationQuery(t, current, "ed25519-c"), status: http.StatusConflict, code: "wrong_state", contains: "PROVISIONING"},
		{name: "another previous key", active: true, query: rotationQuery(t, testkeys.Thumbprint(t, "ed25519-b"), "ed25519-c"), status: http.StatusConflict, code: "wrong_state", contains: "the key the ku document serves"},
		{name: "the current key", active: true, query: rotationQuery(t, current, "ed25519-a"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "X25519", active: true, query: rotationQuery(t, current, "x25519"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "P-256", active: true, query: rotationQuery(t, current, "p256"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "a private key", active: true, query: rotationQuery(t, current, "ed25519-c-private"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "unknown name", fqdn: "cdcdcdcdcdcdcdcd.agents.example.test", query: rotationQuery(t, current, "ed25519-c"), status: http.StatusNotFound, code: "not_found"},
		{name: "no public_key", active: true, query: url.Values{"previous_key_id": {current}}, status: http.StatusBadRequest, code: "bad_request"},
		{name: "no previous_key_id", active: true, query: url.Values{"public_key": {base64.RawURLEncoding.EncodeToString(testkeys.JWK(t, "ed25519-c"))}}, status: http.StatusBadRequest, code: "bad_request"},
		{name: "public_key padded", active: true, query: url.Values{"previous_key_id": {current}, "public_key": {base64.URLEncoding.EncodeToString(testkeys.JWK(t, "ed25519-c")) + "="}}, status: http.StatusBadRequest, code: "invalid_public_key", contains: "base64url"},
		{name: "public_key not JSON", active: true, query: url.Values{"previous_key_id": {current}, "public_key": {base64.RawURLEncoding.EncodeToString([]byte("not json"))}}, status: http.StatusBadRequest, code: "invalid_public_key"},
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
			resp, body := getRotation(t, h, fqdn, c.query)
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
// ed25519-c through the route and signs it with the private fixtures
// named, an empty name leaving its role out, after edit changes the event
// and chain.
func signedRotation(t *testing.T, h http.Handler, previous, next string, edit func(*dnsidlog.LogEvent, *c2sptlog.Chain)) []byte {
	t.Helper()
	resp, prepared := getRotation(t, h, issuanceFQDN, rotationQuery(t, testkeys.Thumbprint(t, "ed25519-a"), "ed25519-c"))
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", prepared)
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
