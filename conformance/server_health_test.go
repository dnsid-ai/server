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
