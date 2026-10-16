package scenarios_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/scenarios"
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

func runCore(t *testing.T, target conformance.Target) (*conformance.Report, conformance.Result) {
	t.Helper()
	r, err := conformance.Run(t.Context(), conformance.Options{
		Target:    target,
		Suites:    []conformance.Suite{conformance.SuiteCore},
		Scenarios: scenarios.All(),
	})
	require.NoError(t, err)
	for _, sc := range r.Suites[0].Scenarios {
		if sc.ID == "server-health" {
			return r, sc
		}
	}
	require.FailNow(t, "server-health not in report")
	return nil, conformance.Result{}
}

func TestServerHealthPasses(t *testing.T) {
	target := stubRegistry(t, jsonHandler(`{"status":"ok","checks":{}}`), jsonHandler(`{"version":"dev","commit":"unknown"}`))
	r, got := runCore(t, target)
	require.Equalf(t, conformance.Pass, got.Status, "steps: %+v", got.Steps)
	require.Len(t, got.Steps, 2)
	assert.Equal(t, "health-ok", got.Steps[0].Name)
	assert.Equal(t, "version-reported", got.Steps[1].Name)
	assert.True(t, got.Required(), "server-health is not tagged required")
	assert.False(t, r.Failed())
	assert.False(t, r.Unreachable())
	assert.Empty(t, r.RequiredNotPassed())
}

func TestServerHealthFails(t *testing.T) {
	cases := map[string]struct {
		health, version http.HandlerFunc
		step            string
	}{
		"health missing":  {nil, jsonHandler(`{"version":"dev"}`), "health-ok"},
		"health not ok":   {jsonHandler(`{"status":"degraded"}`), jsonHandler(`{"version":"dev"}`), "health-ok"},
		"health not json": {jsonHandler(`ok`), jsonHandler(`{"version":"dev"}`), "health-ok"},
		"version empty":   {jsonHandler(`{"status":"ok"}`), jsonHandler(`{"version":""}`), "version-reported"},
		"version missing": {jsonHandler(`{"status":"ok"}`), nil, "version-reported"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r, got := runCore(t, stubRegistry(t, tc.health, tc.version))
			require.Equalf(t, conformance.Fail, got.Status, "steps: %+v", got.Steps)
			require.NotEmpty(t, got.Steps)
			last := got.Steps[len(got.Steps)-1]
			assert.Equal(t, tc.step, last.Name)
			assert.Equal(t, conformance.Fail, last.Status)
			assert.NotEmpty(t, last.Detail)
			assert.True(t, r.Failed())
			missing := r.RequiredNotPassed()
			require.Len(t, missing, 1)
			assert.Equal(t, "server-health", missing[0].ID)
		})
	}
}

func TestUnreachableTargetIsPrecondition(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	r, got := runCore(t, conformance.Target{BaseURL: url})
	assert.Equal(t, conformance.Precondition, got.Status)
	assert.Equal(t, conformance.CodeTargetUnreachable, got.PreconditionCode)
	assert.True(t, r.Unreachable())
	assert.False(t, r.Failed())
}

func TestMissingBaseURLIsPrecondition(t *testing.T) {
	r, got := runCore(t, conformance.Target{})
	assert.Equal(t, conformance.Precondition, got.Status)
	assert.Equal(t, conformance.CodeMissingBaseURL, got.PreconditionCode)
	assert.False(t, r.Unreachable(), "a missing base URL is not an unreachable target")
}

// TestCatalogue checks the properties every scenario must have: a unique
// stable ID, a known suite, a SpecRef exactly when it is a spec scenario,
// and uniquely named steps that all have code.
func TestCatalogue(t *testing.T) {
	seen := map[string]bool{}
	for _, sc := range scenarios.All() {
		require.NotEmptyf(t, sc.ID, "scenario %+v lacks an ID", sc)
		require.NotEmptyf(t, sc.Steps, "scenario %s lacks steps", sc.ID)
		require.Falsef(t, seen[sc.ID], "duplicate scenario ID %s", sc.ID)
		seen[sc.ID] = true
		_, err := conformance.ParseSuite(string(sc.Suite))
		require.NoErrorf(t, err, "scenario %s", sc.ID)
		require.Equalf(t, sc.Suite == conformance.SuiteSpec, sc.SpecRef != "", "scenario %s: spec scenarios carry a SpecRef and only they do", sc.ID)
		names := map[string]bool{}
		for _, st := range sc.Steps {
			require.NotEmptyf(t, st.Name, "scenario %s: a step is unnamed", sc.ID)
			require.NotNilf(t, st.Run, "scenario %s: step %q has no Run", sc.ID, st.Name)
			require.Falsef(t, names[st.Name], "scenario %s: step %q repeats a name", sc.ID, st.Name)
			names[st.Name] = true
		}
	}
	assert.True(t, seen["server-health"], "server-health is not in the catalogue")
}
