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
	"fmt"
	"log/slog"
	"maps"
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

// anonymous accepts every request as the admin named "anonymous", as the
// plugin in components/auth/anonymous does, which these tests cannot
// import since it imports this package.
var anonymous = authenticatorFunc(func(*http.Request) (*Principal, error) {
	return &Principal{Name: "anonymous", Role: RoleAdmin}, nil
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

// TestRoles is the done-when check of step 6.2: on a route that needs
// admin the user token is refused 403 forbidden and the admin token
// reaches the handler, and both reach a route that needs user. A principal
// with no role reaches neither, and a route the table does not name needs
// admin.
func TestRoles(t *testing.T) {
	mux := http.NewServeMux()
	for _, pattern := range []string{"GET /v2/admin", "GET /v2/user", "GET /v2/unnamed"} {
		mux.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
	}
	roles := map[string]Role{"GET /v2/admin": RoleAdmin, "GET /v2/user": RoleUser}
	as := func(role Role) Authenticator {
		return authenticatorFunc(func(*http.Request) (*Principal, error) {
			return &Principal{Name: string(role), Role: role}, nil
		})
	}
	tests := []struct {
		role       Role
		path       string
		wantStatus int
	}{
		{RoleAdmin, "/v2/admin", http.StatusNoContent},
		{RoleUser, "/v2/admin", http.StatusForbidden},
		{"", "/v2/admin", http.StatusForbidden},
		{RoleAdmin, "/v2/user", http.StatusNoContent},
		{RoleUser, "/v2/user", http.StatusNoContent},
		{"", "/v2/user", http.StatusForbidden},
		{RoleAdmin, "/v2/unnamed", http.StatusNoContent},
		{RoleUser, "/v2/unnamed", http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%q on %s", tt.role, tt.path), func(t *testing.T) {
			h := requireAuth(as(tt.role), roles, errorLog{logger: slog.New(slog.DiscardHandler)}, mux)
			resp := serve(t, h, httptest.NewRequest(http.MethodGet, tt.path, nil))
			defer resp.Body.Close()
			require.Equal(t, tt.wantStatus, resp.StatusCode)
			assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
			if tt.wantStatus == http.StatusForbidden {
				var body generated.ErrorResponse
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
				assert.Equal(t, "forbidden", body.Error)
				assert.NotEmpty(t, body.Message)
			}
		})
	}
}

// TestRouteRolesMatchContract checks routeRoles against the embedded
// document, and that checkRoles refuses a table that lacks an operation or
// names one the document does not define.
func TestRouteRolesMatchContract(t *testing.T) {
	spec, err := generated.GetSpec()
	require.NoError(t, err)
	require.NoError(t, checkRoles(spec, routeRoles))

	missing := maps.Clone(routeRoles)
	delete(missing, "POST /v2/agent/{fqdn}/revoke")
	assert.ErrorContains(t, checkRoles(spec, missing), "POST /v2/agent/{fqdn}/revoke")

	extra := maps.Clone(routeRoles)
	extra["POST /v2/agent/{fqdn}/nope"] = RoleAdmin
	assert.ErrorContains(t, checkRoles(spec, extra), "POST /v2/agent/{fqdn}/nope")
}
