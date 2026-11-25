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

package conformance_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

// stubRegistry answers /health and /version the way dnsid-server does.
func stubRegistry(t *testing.T, health, version http.HandlerFunc) conformance.Target {
	t.Helper()
	mux := http.NewServeMux()
	if health != nil {
		mux.HandleFunc("GET /health", health)
	}
	if version != nil {
		mux.HandleFunc("GET /version", version)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return conformance.Target{BaseURL: srv.URL, HTTPClient: srv.Client()}
}

func jsonHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

const healthTags = "@health,@version"

func TestServerHealthPasses(t *testing.T) {
	target := stubRegistry(t, jsonHandler(`{"status":"ok","checks":{}}`), jsonHandler(`{"version":"dev","commit":"unknown"}`))
	status, out := runCore(t, target, healthTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "2 scenarios (2 passed)")
	assert.Contains(t, out, "4 steps (4 passed)")
}

func TestServerHealthFails(t *testing.T) {
	cases := map[string]struct {
		health, version http.HandlerFunc
		detail          string
	}{
		"health missing":  {nil, jsonHandler(`{"version":"dev"}`), "GET /health returned HTTP 404"},
		"health not ok":   {jsonHandler(`{"status":"degraded"}`), jsonHandler(`{"version":"dev"}`), `status "degraded", want "ok"`},
		"health not json": {jsonHandler(`ok`), jsonHandler(`{"version":"dev"}`), "GET /health body is not the expected JSON"},
		"version empty":   {jsonHandler(`{"status":"ok"}`), jsonHandler(`{"version":""}`), "GET /version returned no version"},
		"version missing": {jsonHandler(`{"status":"ok"}`), nil, "GET /version returned HTTP 404"},
		// The code that skips a registration means nothing here.
		"health claims self_managed_disabled": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"self_managed_disabled","message":"nonsense"}`))
		}, jsonHandler(`{"version":"dev"}`), "GET /health returned HTTP 503 self_managed_disabled: nonsense, want 200"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, stubRegistry(t, tc.health, tc.version), healthTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, "2 scenarios (1 passed, 1 failed)", "the other scenario should still pass")
		})
	}
}

// metricsHandler answers /metrics as the Prometheus client does, with
// body as the exposition.
func metricsHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}
}

// stubMetrics is stubRegistry with /metrics too.
func stubMetrics(t *testing.T, metrics http.HandlerFunc) conformance.Target {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", jsonHandler(`{"status":"ok","checks":{}}`))
	mux.HandleFunc("GET /version", jsonHandler(`{"version":"dev","commit":"unknown"}`))
	if metrics != nil {
		mux.HandleFunc("GET /metrics", metrics)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return conformance.Target{BaseURL: srv.URL, HTTPClient: srv.Client()}
}

func TestServerMetrics(t *testing.T) {
	exposition := "# HELP http_requests_total Requests answered, by method, route and status code.\n# TYPE http_requests_total counter\nhttp_requests_total{method=\"GET\",route=\"/health\",status_code=\"200\"} 1\n"
	t.Run("passes", func(t *testing.T) {
		status, out := runCore(t, stubMetrics(t, metricsHandler(exposition)), "@metrics")
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "1 scenarios (1 passed)")
	})
	t.Run("a bare sample passes", func(t *testing.T) {
		status, out := runCore(t, stubMetrics(t, metricsHandler("http_requests_total 3\n")), "@metrics")
		require.Equalf(t, 0, status, "report:\n%s", out)
	})
	cases := map[string]struct {
		metrics http.HandlerFunc
		detail  string
	}{
		"missing":        {nil, "GET /metrics returned HTTP 404"},
		"without it":     {metricsHandler("# TYPE go_goroutines gauge\ngo_goroutines 9\n"), "GET /metrics lists no metric http_requests_total"},
		"a longer name":  {metricsHandler("http_requests_total_created 1\n"), "GET /metrics lists no metric http_requests_total"},
		"only mentioned": {metricsHandler("# HELP http_requests_total requests\n"), "GET /metrics lists no metric http_requests_total"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, stubMetrics(t, tc.metrics), "@metrics")
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
		})
	}
}
