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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/server/generated"
)

// authenticatorFunc adapts a function to Authenticator for the tests.
type authenticatorFunc func(*http.Request) (*Principal, error)

func (f authenticatorFunc) Authenticate(r *http.Request) (*Principal, error) { return f(r) }

// anonymous accepts every request as the principal named "anonymous", as
// the plugin in components/auth/anonymous does, which these tests cannot
// import since it imports this package.
var anonymous = authenticatorFunc(func(*http.Request) (*Principal, error) {
	return &Principal{Name: "anonymous"}, nil
})

// TestRequireAuth is the done-when check of step 2.1: without an
// authenticator every /v2 request gets 401 in the contract's error
// shape, with the anonymous one it reaches the handler, and health and
// version answer either way. Every answer under /v2 is no-store.
func TestRequireAuth(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	contract := func() *http.Request {
		return httptest.NewRequest(http.MethodPost, revokePath, strings.NewReader(`{"reason":"cessationOfOperation"}`))
	}
	tests := []struct {
		name       string
		deps       Deps
		req        *http.Request
		wantStatus int
		wantError  string
	}{
		{"no authenticator refuses a contract route", Deps{}, contract(), http.StatusUnauthorized, "unauthorized"},
		{"no authenticator refuses the prefix itself", Deps{},
			httptest.NewRequest(http.MethodGet, "/v2", nil), http.StatusUnauthorized, "unauthorized"},
		{"no authenticator refuses an unknown route under the prefix", Deps{},
			httptest.NewRequest(http.MethodGet, "/v2/nope", nil), http.StatusUnauthorized, "unauthorized"},
		{"no authenticator refuses before the validator answers", Deps{},
			httptest.NewRequest(http.MethodPost, revokePath, strings.NewReader(`{"reason":123}`)), http.StatusUnauthorized, "unauthorized"},
		{"anonymous reaches the handler", Deps{Authenticator: anonymous, Registry: r}, contract(), http.StatusNotFound, "not_found"},
		{"anonymous leaves a malformed request to the validator", Deps{Authenticator: anonymous, Registry: r},
			httptest.NewRequest(http.MethodPost, revokePath, strings.NewReader(`{"reason":123}`)), http.StatusBadRequest, "bad_request"},
		{"an authenticator that yields nothing refuses", Deps{Authenticator: authenticatorFunc(func(*http.Request) (*Principal, error) { return nil, nil })},
			contract(), http.StatusUnauthorized, "unauthorized"},
		{"an authenticator that fails is an internal error", Deps{Authenticator: authenticatorFunc(func(*http.Request) (*Principal, error) { return nil, errors.New("store down") })},
			contract(), http.StatusInternalServerError, "internal"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := serve(t, New(tt.deps), tt.req.Clone(tt.req.Context()))
			defer resp.Body.Close()
			require.Equal(t, tt.wantStatus, resp.StatusCode)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"), "every answer under /v2")
			var body generated.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			assert.Equal(t, tt.wantError, body.Error)
			assert.NotEmpty(t, body.Message)
			if tt.wantStatus == http.StatusUnauthorized {
				assert.Equal(t, "Bearer", resp.Header.Get("WWW-Authenticate"))
			}
		})
	}

	for _, deps := range []Deps{{}, {Authenticator: anonymous}} {
		h := New(deps)
		resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/api/v1/agent", nil))
		resp.Body.Close()
		assert.Equalf(t, http.StatusNotFound, resp.StatusCode, "the old prefix with authenticator %T", deps.Authenticator)
		for _, path := range []string{"/health", "/version"} {
			resp := serve(t, h, httptest.NewRequest(http.MethodGet, path, nil))
			resp.Body.Close()
			assert.Equalf(t, http.StatusOK, resp.StatusCode, "%s with authenticator %T", path, deps.Authenticator)
			assert.Emptyf(t, resp.Header.Get("Cache-Control"), "%s is outside /v2", path)
		}
		resp = serve(t, h, httptest.NewRequest(http.MethodGet, "/openapi.json", nil))
		resp.Body.Close()
		assert.Equalf(t, http.StatusOK, resp.StatusCode, "/openapi.json with authenticator %T", deps.Authenticator)
	}
	resp := serve(t, New(Deps{Authenticator: anonymous, Registry: r}), httptest.NewRequest(http.MethodGet, "/v2/agent", nil))
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"), "a success under /v2 too")
}

// TestPrincipalReachesHandler mounts a route under /v2 and reads the
// principal the middleware put in the context: a mounted route is guarded
// like a contract route, and a handler sees who called it.
func TestPrincipalReachesHandler(t *testing.T) {
	var seen Principal
	var ok bool
	extra := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, ok = PrincipalFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})

	resp := serve(t, New(Deps{}, WithHandler("GET /v2/extra", extra)), httptest.NewRequest(http.MethodGet, "/v2/extra", nil))
	resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "a mounted route under the prefix is guarded")
	assert.False(t, ok)

	resp = serve(t, New(Deps{Authenticator: anonymous}, WithHandler("GET /v2/extra", extra)), httptest.NewRequest(http.MethodGet, "/v2/extra", nil))
	resp.Body.Close()
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	assert.True(t, ok)
	assert.Equal(t, Principal{Name: "anonymous"}, seen)

	_, ok = PrincipalFrom(t.Context())
	assert.False(t, ok, "no principal outside the middleware")
}
