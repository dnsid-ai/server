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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/dnsid-ai/server/server/generated"
)

// revokePath is a contract route with a body, for name a.example.test.
const revokePath = "/v2/agent/a.example.test/revoke"

func TestHealthVersionAndContract(t *testing.T) {
	h := New(Deps{Authenticator: anonymous})

	t.Run("health", func(t *testing.T) {
		resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/health", nil))
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
		var body generated.HealthResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		assert.Equal(t, generated.HealthResponseStatusOk, body.Status)
	})

	t.Run("version", func(t *testing.T) {
		resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/version", nil))
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var body generated.VersionResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		assert.NotEmpty(t, body.Version)
	})

	t.Run("contract", func(t *testing.T) {
		resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/openapi.json", nil))
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
		assert.Equal(t, "no-cache", resp.Header.Get("Cache-Control"))
		var served struct {
			Info struct {
				Version string `json:"version"`
			} `json:"info"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&served))
		raw, err := os.ReadFile("../api/openapi.yaml")
		require.NoError(t, err)
		var document struct {
			Info struct {
				Version string `yaml:"version"`
			} `yaml:"info"`
		}
		require.NoError(t, yaml.Unmarshal(raw, &document))
		require.NotEmpty(t, document.Info.Version)
		assert.Equal(t, document.Info.Version, served.Info.Version)
	})

	t.Run("unknown route", func(t *testing.T) {
		resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/nope", nil))
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})
}

// TestRequestValidation sends requests to the routes of a name the
// registry does not hold, so one the validator passes is the handler's
// 404. A body member the contract does not define is 400.
func TestRequestValidation(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	tests := []struct {
		name        string
		method      string
		path        string
		contentType string
		body        string
		wantStatus  int
		wantMessage string
	}{
		{"body that matches reaches the handler", http.MethodPost, revokePath, "application/json", `{"reason":"cessationOfOperation"}`, http.StatusNotFound, "no agent is registered"},
		{"body with no Content-Type is taken as JSON", http.MethodPost, revokePath, "", `{"reason":"cessationOfOperation"}`, http.StatusNotFound, "no agent is registered"},
		{"unknown field", http.MethodPost, revokePath, "application/json", `{"reason":"cessationOfOperation","bogus":1}`, http.StatusBadRequest, "bogus"},
		{"wrong field type", http.MethodPost, revokePath, "application/json", `{"reason":123}`, http.StatusBadRequest, "reason"},
		{"missing required field", http.MethodPost, revokePath, "application/json", `{}`, http.StatusBadRequest, "reason"},
		{"empty body", http.MethodPost, revokePath, "application/json", ``, http.StatusBadRequest, "required"},
		{"body of another type", http.MethodPost, revokePath, "text/plain", `{"reason":"cessationOfOperation"}`, http.StatusBadRequest, "Content-Type"},
		{"query parameter outside the document", http.MethodGet, "/v2/agent?limit=abc", "", ``, http.StatusBadRequest, "limit"},
	}
	key := string(publicJWK(t))
	tests = append(tests, []struct {
		name        string
		method      string
		path        string
		contentType string
		body        string
		wantStatus  int
		wantMessage string
	}{
		{"unknown field in a registration", http.MethodPost, "/v2/agent", "application/json", `{"fqdn":"abababababababab.agents.example.test","public_key":` + key + `,"managed":true}`, http.StatusBadRequest, "managed"},
		{"unknown field in a rotation", http.MethodPost, "/v2/agent/nobody.agents.example.test/prepare/key-rotation", "application/json", `{"previous_key_id":"k","public_key":` + key + `,"bogus":1}`, http.StatusBadRequest, "bogus"},
		{"unknown member of a key is allowed", http.MethodPost, "/v2/agent/nobody.agents.example.test/prepare/key-rotation", "application/json", `{"previous_key_id":"k","public_key":` + strings.Replace(key, "{", `{"bogus":1,`, 1) + `}`, http.StatusNotFound, "no agent is registered"},
	}...)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
			if tt.contentType != "" {
				req.Header.Set("Content-Type", tt.contentType)
			}
			resp := serve(t, h, req)
			defer resp.Body.Close()
			require.Equal(t, tt.wantStatus, resp.StatusCode)
			var body generated.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			if tt.wantStatus == http.StatusBadRequest {
				assert.Equal(t, "bad_request", body.Error)
			}
			assert.Contains(t, body.Message, tt.wantMessage)
		})
	}
}

// TestEmbed mounts the server's handler at the root of a router of the
// importer's own, beside a route of its own, and both answer.
func TestEmbed(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/", New(Deps{}))
	mux.Handle("GET /extra", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "extra")
	}))

	resp := serve(t, mux, httptest.NewRequest(http.MethodGet, "/extra", nil))
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "extra", string(body))

	resp = serve(t, mux, httptest.NewRequest(http.MethodGet, "/health", nil))
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	resp = serve(t, mux, httptest.NewRequest(http.MethodGet, "/v2/agent", nil))
	resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

// TestNoRoute: under /v2 a path no route takes is 404 not_found and a
// method its route does not take is 405 method_not_allowed with Allow,
// both in the contract's error shape; outside /v2 the mux answers as
// before.
func TestNoRoute(t *testing.T) {
	h := New(Deps{Authenticator: anonymous})
	tests := []struct {
		method, path string
		status       int
		code, allow  string
	}{
		{http.MethodGet, "/v2", http.StatusNotFound, "not_found", ""},
		{http.MethodGet, "/v2/nope", http.StatusNotFound, "not_found", ""},
		{http.MethodPost, "/v2/agent/a.example.test/nope", http.StatusNotFound, "not_found", ""},
		{http.MethodDelete, "/v2/agent", http.StatusMethodNotAllowed, "method_not_allowed", "GET, HEAD, POST"},
		{http.MethodPost, "/v2/agent/a.example.test/status", http.StatusMethodNotAllowed, "method_not_allowed", "GET, HEAD"},
		{http.MethodGet, "/v2/agent/a.example.test", http.StatusNotFound, "not_found", ""},
		{http.MethodPost, "/v2/agent/a.example.test/tlog/events", http.StatusNotFound, "not_found", ""},
		{http.MethodPost, "/v2/agent/a.example.test/entries", http.StatusNotFound, "not_found", ""},
		{http.MethodGet, revokePath, http.StatusMethodNotAllowed, "method_not_allowed", "POST"},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			resp := serve(t, h, httptest.NewRequest(tt.method, tt.path, nil))
			defer resp.Body.Close()
			require.Equal(t, tt.status, resp.StatusCode)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
			assert.Equal(t, tt.allow, resp.Header.Get("Allow"))
			var body generated.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			assert.Equal(t, tt.code, body.Error)
			assert.NotEmpty(t, body.Message)
		})
	}

	resp := serve(t, h, httptest.NewRequest(http.MethodPost, "/health", nil))
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
	assert.Equal(t, "GET, HEAD", resp.Header.Get("Allow"))
	assert.Contains(t, resp.Header.Get("Content-Type"), "text/plain", "outside /v2 the mux answers")
}
