package scenarios_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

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
		Scenarios: only(scenarios.All(), "server-health"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range r.Suites[0].Scenarios {
		if sc.ID == "server-health" {
			return r, sc
		}
	}
	t.Fatal("server-health not in report")
	return nil, conformance.Result{}
}

// only keeps the scenarios with the given IDs, so a test of one scenario
// is not disturbed by the others in its suite.
func only(all []*conformance.Scenario, ids ...string) []*conformance.Scenario {
	var kept []*conformance.Scenario
	for _, sc := range all {
		for _, id := range ids {
			if sc.ID == id {
				kept = append(kept, sc)
			}
		}
	}
	return kept
}

func TestServerHealthPasses(t *testing.T) {
	target := stubRegistry(t, jsonHandler(`{"status":"ok","checks":{}}`), jsonHandler(`{"version":"dev","commit":"unknown"}`))
	r, got := runCore(t, target)
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if len(got.Steps) != 2 || got.Steps[0].Name != "health-ok" || got.Steps[1].Name != "version-reported" {
		t.Fatalf("steps = %+v", got.Steps)
	}
	if !got.Required() {
		t.Fatal("server-health is not tagged required")
	}
	if r.Failed() || r.Unreachable() || len(r.RequiredNotPassed()) != 0 {
		t.Fatalf("report flags wrong: failed=%v unreachable=%v required=%v", r.Failed(), r.Unreachable(), r.RequiredNotPassed())
	}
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
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			last := got.Steps[len(got.Steps)-1]
			if last.Name != tc.step || last.Status != conformance.Fail || last.Detail == "" {
				t.Fatalf("failing step = %+v, want %s", last, tc.step)
			}
			if !r.Failed() {
				t.Fatal("report.Failed() = false")
			}
			if missing := r.RequiredNotPassed(); len(missing) != 1 || missing[0].ID != "server-health" {
				t.Fatalf("RequiredNotPassed = %+v", missing)
			}
		})
	}
}

func TestUnreachableTargetIsPrecondition(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	r, got := runCore(t, conformance.Target{BaseURL: url})
	if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeTargetUnreachable {
		t.Fatalf("status = %s code = %q, want PRECONDITION %s", got.Status, got.PreconditionCode, conformance.CodeTargetUnreachable)
	}
	if !r.Unreachable() || r.Failed() {
		t.Fatalf("unreachable=%v failed=%v", r.Unreachable(), r.Failed())
	}
}

func TestMissingBaseURLIsPrecondition(t *testing.T) {
	r, got := runCore(t, conformance.Target{})
	if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeMissingBaseURL {
		t.Fatalf("status = %s code = %q", got.Status, got.PreconditionCode)
	}
	if r.Unreachable() {
		t.Fatal("a missing base URL is not an unreachable target")
	}
}

// TestCatalogue checks the properties every scenario must have: a unique
// stable ID, a known suite, a SpecRef exactly when it is a spec scenario,
// and uniquely named steps that all have code.
func TestCatalogue(t *testing.T) {
	seen := map[string]bool{}
	for _, sc := range scenarios.All() {
		if sc.ID == "" || len(sc.Steps) == 0 {
			t.Fatalf("scenario %+v lacks an ID or steps", sc)
		}
		if seen[sc.ID] {
			t.Fatalf("duplicate scenario ID %s", sc.ID)
		}
		seen[sc.ID] = true
		if _, err := conformance.ParseSuite(string(sc.Suite)); err != nil {
			t.Fatalf("scenario %s: %v", sc.ID, err)
		}
		if (sc.Suite == conformance.SuiteSpec) != (sc.SpecRef != "") {
			t.Fatalf("scenario %s: spec scenarios carry a SpecRef and only they do", sc.ID)
		}
		names := map[string]bool{}
		for _, st := range sc.Steps {
			if st.Name == "" || st.Run == nil || names[st.Name] {
				t.Fatalf("scenario %s: step %q is unnamed, has no Run or repeats a name", sc.ID, st.Name)
			}
			names[st.Name] = true
		}
	}
	if !seen["server-health"] {
		t.Fatal("server-health is not in the catalogue")
	}
}
