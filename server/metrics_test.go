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
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scrape reads /metrics on h and returns the status and the exposition.
func scrape(t *testing.T, h http.Handler) (*http.Response, string) {
	t.Helper()
	resp, body := read(t, h, http.MethodGet, "/metrics")
	return resp, string(body)
}

// TestMetrics: with a Metrics registry the server counts every request it
// answers, by method, ServeMux pattern and status code, and serves the
// exposition at /metrics to a principal; without one the route is absent.
func TestMetrics(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	reg := prometheus.NewRegistry()
	h := New(Deps{Metrics: reg, Registry: r, Authenticator: anonymous})
	fqdn := registerAgent(t, h)

	for _, path := range []string{"/health", "/v2/agent/" + fqdn + "/status", "/nope"} {
		resp, _ := read(t, h, http.MethodGet, path)
		resp.Body.Close()
	}
	resp, body := scrape(t, h)
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	assert.Contains(t, resp.Header.Get("Content-Type"), "text/plain")
	assert.Contains(t, body, `http_requests_total{method="GET",route="/health",status_code="200"} 1`+"\n")
	assert.Contains(t, body, `http_requests_total{method="GET",route="/v2/agent/{fqdn}/status",status_code="200"} 1`+"\n")
	assert.Contains(t, body, `http_requests_total{method="POST",route="/v2/agent",status_code="201"} 1`+"\n")
	assert.Contains(t, body, `http_requests_total{method="GET",route="unmatched",status_code="404"} 1`+"\n")
	assert.Contains(t, body, `http_request_duration_seconds_count{method="GET",route="/health",status_code="200"} 1`+"\n")
	assert.NotContains(t, body, fqdn, "a label never takes an agent's name")

	t.Run("an agent's host", func(t *testing.T) {
		resp := serveOn(t, h, fqdn, "/metrics")
		resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
		resp = serveOn(t, h, fqdn, "/.well-known/jwks.json")
		resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		_, body := scrape(t, h)
		assert.Contains(t, body, `http_requests_total{method="GET",route="/",status_code="404"} 1`+"\n")
		assert.Contains(t, body, `http_requests_total{method="GET",route="/.well-known/jwks.json",status_code="200"} 1`+"\n")
		assert.NotContains(t, body, fqdn)
	})

	t.Run("a GET redirect", func(t *testing.T) {
		// The mux's trailing-slash redirect for any other method carries
		// the pattern it matched, never the request's path.
		for _, path := range []string{"/tlog/tile/g1", "/tlog/tile/g2"} {
			resp, _ := read(t, h, http.MethodGet, path)
			resp.Body.Close()
			assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
		}
		_, body := scrape(t, h)
		assert.NotContains(t, body, "/tlog/tile/g1")
		assert.Contains(t, body, `http_requests_total{method="GET",route="/tlog/tile/{level}/{index...}",status_code="307"} 2`+"\n")
	})

	t.Run("a CONNECT", func(t *testing.T) {
		// The mux names a CONNECT's trailing-slash redirect by the request's
		// own path, which must never reach the route label.
		for _, path := range []string{"/tlog/tile/a1", "/tlog/tile/a2"} {
			resp, _ := read(t, h, http.MethodConnect, path)
			resp.Body.Close()
			assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
		}
		_, body := scrape(t, h)
		assert.NotContains(t, body, "/tlog/tile/a1")
		assert.Contains(t, body, `http_requests_total{method="other",route="unmatched",status_code="307"} 2`+"\n")
	})

	t.Run("no principal", func(t *testing.T) {
		// A header stands in for a credential, so the same server counts
		// the refusal and then serves the scrape that shows it.
		auth := authenticatorFunc(func(r *http.Request) (*Principal, error) {
			if r.Header.Get("X-Credential") == "" {
				return nil, nil
			}
			return &Principal{Name: "user", Role: RoleUser}, nil
		})
		closed := New(Deps{Metrics: prometheus.NewRegistry(), Registry: r, Authenticator: auth})
		resp, body := scrape(t, closed)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Equal(t, "Bearer", resp.Header.Get("WWW-Authenticate"))
		assert.Equal(t, "unauthorized", errorBody(t, []byte(body)).Error)
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.Header.Set("X-Credential", "yes")
		resp = serve(t, closed, req)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		exposition, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Contains(t, string(exposition), `http_requests_total{method="GET",route="unmatched",status_code="401"} 1`+"\n")
	})

	t.Run("no registry", func(t *testing.T) {
		resp, _ := scrape(t, New(Deps{Registry: r, Authenticator: anonymous}))
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	t.Run("the user role gets the mux's 404 and 405", func(t *testing.T) {
		user := authenticatorFunc(func(*http.Request) (*Principal, error) {
			return &Principal{Name: "user", Role: RoleUser}, nil
		})
		resp, _ := scrape(t, New(Deps{Registry: r, Authenticator: user}))
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "no metrics route")
		resp, _ = read(t, New(Deps{Metrics: prometheus.NewRegistry(), Registry: r, Authenticator: user}), http.MethodPost, "/metrics")
		resp.Body.Close()
		assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
		assert.Equal(t, "GET, HEAD", resp.Header.Get("Allow"))
	})
}

// TestStatusWriterUnwraps: the writer that captures the status code
// still lets http.ResponseController reach the real writer.
func TestStatusWriterUnwraps(t *testing.T) {
	rec := httptest.NewRecorder()
	w := &statusWriter{ResponseWriter: rec}
	require.NoError(t, http.NewResponseController(w).Flush())
	assert.True(t, rec.Flushed)
	assert.Equal(t, http.StatusOK, w.statusCode(), "nothing written yet reads as 200")
	_, err := w.Write([]byte("x"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, w.statusCode())
	w.WriteHeader(http.StatusTeapot)
	assert.Equal(t, http.StatusOK, w.statusCode(), "the first code written stands")
	assert.Equal(t, "x", rec.Body.String())
}
