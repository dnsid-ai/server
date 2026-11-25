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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

const recordFQDN = "abababababababab.agents.example.test"

// recordServer is a server over a registry with the fixture entity key
// and one agent registered with a capabilities URL. The store comes back
// so a test can put the agent in another state.
func recordServer(t *testing.T) (http.Handler, *registry.Registry, *sqlite.Store) {
	t.Helper()
	store, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	r, err := newWithDefaults(t, store, registry.Options{
		Zone: "agents.example.test", Entity: "example.test", ExternalURL: "https://registry.example.test",
		Signer: fixtureSigner(t), Rand: strings.NewReader(strings.Repeat("\xab", 1024)),
	})
	require.NoError(t, err)
	h := New(Deps{Authenticator: anonymous, Registry: r})
	// The agent's key is the ed25519-b fixture, since the entity key is ed25519-a.
	resp := create(t, h, `{"managed":true,"public_key":`+string(testkeys.JWK(t, "ed25519-b"))+`,"capabilities_url":"https://alice.example.test/caps"}`)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	return h, r, store
}

// post sends body to the route of the agent named fqdn and returns the
// response, checked against the document by serve.
func post(t *testing.T, h http.Handler, fqdn, route, body string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/"+fqdn+"/"+route, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return serve(t, h, req)
}

// TestGetIdentityRecord is the done-when check of the record route: 200
// with the agent's fqdn, the entity key's kid, canonical content a
// client parses and the record's tags, with no expiresAt.
func TestGetIdentityRecord(t *testing.T) {
	h, r, _ := recordServer(t)
	kid := testkeys.Thumbprint(t, "ed25519-a")
	require.Equal(t, kid, r.SigningKID())

	resp := post(t, h, recordFQDN, "record", `{"signingKid":"`+kid+`"}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.Equal(t, recordFQDN, body["fqdn"])
	assert.Equal(t, kid, body["signingKid"])
	assert.NotContains(t, body, "expiresAt", "this registry's records do not expire")

	canonical, _ := body["canonicalContent"].(string)
	rec, err := dnsid.ParseUnsignedCanonical(canonical)
	require.NoError(t, err)
	assert.Equal(t, string(r.Record(mustAgent(t, r, recordFQDN)).CanonicalContent()), canonical)
	tags, _ := body["tags"].(map[string]any)
	assert.Len(t, tags, len(dnsid.Tags(rec)))
	for name, want := range dnsid.Tags(rec) {
		assert.Equal(t, want, tags[name], name)
	}
	assert.Equal(t, "https://alice.example.test/caps", tags["cu"])
	assert.Equal(t, "example.test", tags["gi"])
	assert.NotContains(t, tags, "sg")
}

// TestSubmitSignature: the signature route is a stub until step 13.2,
// whatever the agent's state, and writes nothing to DNS.
func TestSubmitSignature(t *testing.T) {
	h, _, _ := recordServer(t)
	resp := post(t, h, recordFQDN, "signature", `{"signature":"placeholder"}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusNotImplemented, resp.StatusCode)
	assert.Equal(t, "not_implemented", decodeError(t, resp).Error)
}

// TestRecordRoutesRefuse checks each refusal of the two routes in the
// error shape: an unknown name, a body the document refuses, a signing
// kid that is empty or not the entity key's, and an agent in a terminal
// state.
func TestRecordRoutesRefuse(t *testing.T) {
	kid := testkeys.Thumbprint(t, "ed25519-a")
	cases := map[string]struct {
		fqdn, route, body string
		state             dnsidlog.AgentState
		status            int
		code              string
	}{
		"record for an unknown name":          {"nobody.agents.example.test", "record", `{"signingKid":"` + kid + `"}`, "", http.StatusNotFound, "not_found"},
		"record for a non-name":               {"not%20a%20name", "record", `{"signingKid":"` + kid + `"}`, "", http.StatusNotFound, "not_found"},
		"record without a body":               {recordFQDN, "record", ``, "", http.StatusBadRequest, "bad_request"},
		"record with no signingKid":           {recordFQDN, "record", `{}`, "", http.StatusBadRequest, "bad_request"},
		"record with a kid of the wrong type": {recordFQDN, "record", `{"signingKid":1}`, "", http.StatusBadRequest, "bad_request"},
		"record with an empty kid":            {recordFQDN, "record", `{"signingKid":""}`, "", http.StatusUnprocessableEntity, "signing_kid_empty"},
		"record naming the operational key":   {recordFQDN, "record", `{"signingKid":"` + testkeys.Thumbprint(t, "ed25519-b") + `"}`, "", http.StatusUnprocessableEntity, "signing_kid_mismatch"},
		"record for a retired agent":          {recordFQDN, "record", `{"signingKid":"` + kid + `"}`, dnsidlog.AgentStateRetired, http.StatusConflict, "wrong_state"},
		"record for a revoked agent":          {recordFQDN, "record", `{"signingKid":"` + kid + `"}`, dnsidlog.AgentStateRevoked, http.StatusConflict, "wrong_state"},
		"record for an active agent":          {recordFQDN, "record", `{"signingKid":"` + kid + `"}`, dnsidlog.AgentStateActive, http.StatusOK, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h, r, store := recordServer(t)
			if tc.state != "" {
				putInState(t, r, store, recordFQDN, tc.state)
			}
			resp := post(t, h, tc.fqdn, tc.route, tc.body)
			defer resp.Body.Close()
			require.Equal(t, tc.status, resp.StatusCode)
			if tc.code == "" {
				return
			}
			body := decodeError(t, resp)
			assert.Equal(t, tc.code, body.Error)
			assert.NotEmpty(t, body.Message)
		})
	}
}

// TestRecordRoutesNeedAPrincipal checks that both routes are behind the
// authenticator.
func TestRecordRoutesNeedAPrincipal(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Registry: r})
	for _, route := range []string{"record", "signature"} {
		resp := post(t, h, recordFQDN, route, `{}`)
		resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, route)
	}
}

// TestRecordRoutesWithoutRegistry checks that a server built without a
// registry answers the record route 500.
func TestRecordRoutesWithoutRegistry(t *testing.T) {
	h := New(Deps{Authenticator: anonymous})
	for route, body := range map[string]string{"record": `{"signingKid":"k"}`} {
		resp := post(t, h, recordFQDN, route, body)
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		assert.Equalf(t, http.StatusInternalServerError, resp.StatusCode, "%s: %s", route, raw)
	}
}

func mustAgent(t *testing.T, r *registry.Registry, fqdn string) *registry.Agent {
	t.Helper()
	agent, err := r.Get(context.Background(), fqdn)
	require.NoError(t, err)
	return agent
}

// putInState moves the stored agent to state through the transition
// table, ACTIVE first for a terminal state.
func putInState(t *testing.T, r *registry.Registry, store *sqlite.Store, fqdn string, state dnsidlog.AgentState) {
	t.Helper()
	agent := mustAgent(t, r, fqdn)
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t0))
	switch state {
	case dnsidlog.AgentStateActive:
	case dnsidlog.AgentStateRevoked:
		require.NoError(t, agent.Revoke("keyCompromise", t0))
	default:
		require.NoError(t, agent.Transition(state, t0))
	}
	require.NoError(t, store.UpdateAgent(context.Background(), agent))
}
