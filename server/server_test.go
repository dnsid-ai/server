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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/server/generated"
)

func TestHealthAndVersion(t *testing.T) {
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

	t.Run("contract route not implemented yet", func(t *testing.T) {
		resp := serve(t, h, httptest.NewRequest(http.MethodPost, "/api/v1/agent/a.example.test/signature", strings.NewReader(`{"signature":"x"}`)))
		defer resp.Body.Close()
		require.Equal(t, http.StatusNotImplemented, resp.StatusCode)
		var body generated.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		assert.Equal(t, "not_implemented", body.Error)
	})

	t.Run("unknown route", func(t *testing.T) {
		resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/nope", nil))
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})
}

func TestRequestValidation(t *testing.T) {
	h := New(Deps{Authenticator: anonymous})
	tests := []struct {
		name        string
		method      string
		path        string
		contentType string
		body        string
		wantStatus  int
		wantMessage string
	}{
		{"body that matches reaches the handler", http.MethodPost, "/api/v1/agent/a.example.test/signature", "application/json", `{"signature":"x"}`, http.StatusNotImplemented, ""},
		{"body with no Content-Type is taken as JSON", http.MethodPost, "/api/v1/agent/a.example.test/signature", "", `{"signature":"x"}`, http.StatusNotImplemented, ""},
		{"unknown field is allowed", http.MethodPost, "/api/v1/agent/a.example.test/signature", "application/json", `{"signature":"x","bogus":1}`, http.StatusNotImplemented, ""},
		{"wrong field type", http.MethodPost, "/api/v1/agent/a.example.test/signature", "application/json", `{"signature":123}`, http.StatusBadRequest, "signature"},
		{"missing required field", http.MethodPost, "/api/v1/agent/a.example.test/signature", "application/json", `{}`, http.StatusBadRequest, "signature"},
		{"empty body", http.MethodPost, "/api/v1/agent/a.example.test/signature", "application/json", ``, http.StatusBadRequest, "required"},
		{"body of another type", http.MethodPost, "/api/v1/agent/a.example.test/signature", "text/plain", `{"signature":"x"}`, http.StatusBadRequest, "Content-Type"},
		{"query parameter outside the document", http.MethodGet, "/api/v1/agent?limit=abc", "", ``, http.StatusBadRequest, "limit"},
	}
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

func TestWithHandler(t *testing.T) {
	extra := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "extra")
	})
	h := New(Deps{}, WithHandler("GET /extra", extra))

	resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/extra", nil))
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "extra", string(body))
}
