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
	h := New(Deps{})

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
		resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/api/v1/agent/agent.example.com/status", nil))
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
	h := New(Deps{})
	post := func(path, body string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		return req
	}

	t.Run("body that matches the document reaches the handler", func(t *testing.T) {
		resp := serve(t, h, post("/api/v1/api-keys", `{"name":"ci"}`))
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotImplemented, resp.StatusCode)
	})

	t.Run("body that does not match the document is refused", func(t *testing.T) {
		resp := serve(t, h, post("/api/v1/api-keys", `{"name":123}`))
		defer resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		var body generated.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		assert.Equal(t, "bad_request", body.Error)
		assert.Contains(t, body.Message, "name")
	})

	t.Run("missing required field is refused", func(t *testing.T) {
		resp := serve(t, h, post("/api/v1/api-keys", `{}`))
		defer resp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})

	t.Run("query parameter outside the document is refused", func(t *testing.T) {
		resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/api/v1/agent?limit=abc", nil))
		defer resp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})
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
