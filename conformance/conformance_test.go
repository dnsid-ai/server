package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// stubRegistry answers /health and /version the way dnsid-server does.
func stubRegistry(t *testing.T, health, version http.HandlerFunc) *Target {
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
	return &Target{BaseURL: srv.URL, HTTPClient: srv.Client()}
}

func jsonHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

func result(t *testing.T, r *Report, id string) Result {
	t.Helper()
	for _, s := range r.Suites {
		for _, sc := range s.Scenarios {
			if sc.ID == id {
				return sc
			}
		}
	}
	t.Fatalf("scenario %s not in report", id)
	return Result{}
}

func TestServerHealthPasses(t *testing.T) {
	target := stubRegistry(t, jsonHandler(`{"status":"ok","checks":{}}`), jsonHandler(`{"version":"dev","commit":"unknown"}`))
	r, err := Run(context.Background(), Options{Target: *target, Suites: []Suite{SuiteCore}})
	if err != nil {
		t.Fatal(err)
	}
	got := result(t, r, "server-health")
	if got.Status != Pass {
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
			target := stubRegistry(t, tc.health, tc.version)
			r, err := Run(context.Background(), Options{Target: *target, Suites: []Suite{SuiteCore}})
			if err != nil {
				t.Fatal(err)
			}
			got := result(t, r, "server-health")
			if got.Status != Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			last := got.Steps[len(got.Steps)-1]
			if last.Name != tc.step || last.Status != Fail || last.Detail == "" {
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
	r, err := Run(context.Background(), Options{Target: Target{BaseURL: url}, Suites: []Suite{SuiteCore}})
	if err != nil {
		t.Fatal(err)
	}
	got := result(t, r, "server-health")
	if got.Status != Precondition || got.PreconditionCode != CodeTargetUnreachable {
		t.Fatalf("status = %s code = %q, want PRECONDITION %s", got.Status, got.PreconditionCode, CodeTargetUnreachable)
	}
	if !r.Unreachable() || r.Failed() {
		t.Fatalf("unreachable=%v failed=%v", r.Unreachable(), r.Failed())
	}
}

func TestMissingBaseURLIsPrecondition(t *testing.T) {
	r, err := Run(context.Background(), Options{Suites: []Suite{SuiteCore}})
	if err != nil {
		t.Fatal(err)
	}
	got := result(t, r, "server-health")
	if got.Status != Precondition || got.PreconditionCode != CodeMissingBaseURL {
		t.Fatalf("status = %s code = %q", got.Status, got.PreconditionCode)
	}
	if r.Unreachable() {
		t.Fatal("a missing base URL is not an unreachable target")
	}
}

func TestSkipAndUnknownSuite(t *testing.T) {
	r, err := Run(context.Background(), Options{Suites: []Suite{SuiteCore}, Skip: []string{"server-health"}})
	if err != nil {
		t.Fatal(err)
	}
	got := result(t, r, "server-health")
	if got.Status != Skipped || len(got.Steps) != 0 {
		t.Fatalf("skipped scenario = %+v", got)
	}
	if missing := r.RequiredNotPassed(); len(missing) != 1 {
		t.Fatalf("a skipped required scenario must be listed, got %+v", missing)
	}

	if _, err := Run(context.Background(), Options{Suites: []Suite{"nope"}}); err == nil {
		t.Fatal("unknown suite accepted")
	}

	r, err = Run(context.Background(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Suites) != len(Suites) {
		t.Fatalf("default run covers %d suites, want %d", len(r.Suites), len(Suites))
	}
}

func TestStepPanicAndCleanup(t *testing.T) {
	var cleaned bool
	catalog := []*Scenario{{
		ID:    "panics",
		Suite: SuiteCore,
		Steps: []Step{
			{Name: "boom", Run: func(context.Context, *Target) error { panic("kaboom") }},
			{Name: "never", Run: func(context.Context, *Target) error { return nil }},
		},
		Cleanup: func(context.Context, *Target) error { cleaned = true; return nil },
	}, {
		ID:    "cleanup-fails",
		Suite: SuiteCore,
		Steps: []Step{{Name: "fine", Run: func(context.Context, *Target) error { return nil }}},
		Cleanup: func(context.Context, *Target) error {
			return errors.New("could not delete the agent")
		},
	}, {
		ID:    "needs-feature",
		Suite: SuiteCore,
		Steps: []Step{{Name: "gated", Run: func(context.Context, *Target) error {
			return Preconditionf("self_managed_disabled", "target refused self-managed registration")
		}}},
	}}
	r, err := Run(context.Background(), Options{Suites: []Suite{SuiteCore}, Scenarios: catalog})
	if err != nil {
		t.Fatal(err)
	}

	p := result(t, r, "panics")
	if p.Status != Fail || len(p.Steps) != 2 || p.Steps[0].Name != "boom" || !strings.Contains(p.Steps[0].Detail, "kaboom") || p.Steps[1].Name != "cleanup" {
		t.Fatalf("panicking scenario = %+v", p)
	}
	if !cleaned {
		t.Fatal("cleanup did not run after a failed step")
	}

	c := result(t, r, "cleanup-fails")
	if c.Status != Fail || c.Steps[len(c.Steps)-1].Name != "cleanup" {
		t.Fatalf("cleanup failure = %+v", c)
	}

	n := result(t, r, "needs-feature")
	if n.Status != Precondition || n.PreconditionCode != "self_managed_disabled" {
		t.Fatalf("gated scenario = %+v", n)
	}
	if r.Unreachable() {
		t.Fatal("a feature precondition is not unreachability")
	}
}

func TestReportWriters(t *testing.T) {
	target := stubRegistry(t, nil, nil)
	fixed := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	r, err := Run(context.Background(), Options{
		Target: *target,
		Suites: []Suite{SuiteCore, SuiteAuth},
		Now:    func() time.Time { return fixed },
	})
	if err != nil {
		t.Fatal(err)
	}

	var js bytes.Buffer
	if err := r.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		GeneratedAt time.Time `json:"generated_at"`
		Target      string    `json:"target"`
		Suites      []struct {
			Name      string `json:"name"`
			Scenarios []struct {
				ID     string `json:"id"`
				Status string `json:"status"`
				Steps  []struct {
					Name, Status, Detail string
				} `json:"steps"`
			} `json:"scenarios"`
		} `json:"suites"`
	}
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.GeneratedAt.Equal(fixed) || decoded.Target != target.BaseURL {
		t.Fatalf("header = %+v", decoded)
	}
	if len(decoded.Suites) != 2 || decoded.Suites[0].Name != "core" || decoded.Suites[1].Name != "auth" {
		t.Fatalf("suites = %+v", decoded.Suites)
	}
	sc := decoded.Suites[0].Scenarios[0]
	if sc.ID != "server-health" || sc.Status != "FAIL" || len(sc.Steps) != 1 || sc.Steps[0].Name != "health-ok" {
		t.Fatalf("scenario = %+v", sc)
	}
	if len(decoded.Suites[1].Scenarios) != 0 {
		t.Fatalf("auth suite has scenarios: %+v", decoded.Suites[1].Scenarios)
	}

	var md bytes.Buffer
	if err := r.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"## Required scenarios that did not pass",
		"## Suite `core`",
		"| `server-health` | FAIL | health-ok | GET /health returned 404, want 200 |",
		"## Suite `auth`",
		"No scenarios.",
	} {
		if !strings.Contains(md.String(), want) {
			t.Fatalf("markdown lacks %q:\n%s", want, md.String())
		}
	}
}

func TestPrettyReport(t *testing.T) {
	target := stubRegistry(t, nil, nil)
	r, err := Run(context.Background(), Options{Target: *target, Suites: []Suite{SuiteCore, SuiteAuth}})
	if err != nil {
		t.Fatal(err)
	}

	var plain bytes.Buffer
	if err := r.Write(&plain, FormatPretty, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"dnsid-conformance target " + target.BaseURL,
		"\ncore\n  server-health  FAIL  health-ok: GET /health returned 404, want 200\n",
		"\nauth\n  no scenarios\n",
		"\nrequired scenarios that did not pass\n  server-health  FAIL",
		"\n0 passed, 1 failed, 0 precondition, 0 skipped\n",
	} {
		if !strings.Contains(plain.String(), want) {
			t.Fatalf("pretty report lacks %q:\n%s", want, plain.String())
		}
	}
	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatal("plain report contains escape sequences")
	}

	var colored bytes.Buffer
	if err := r.Write(&colored, FormatPretty, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(colored.String(), ansiRed+"FAIL"+ansiReset) {
		t.Fatalf("coloured report does not paint FAIL red:\n%q", colored.String())
	}

	if _, err := ParseFormat("yaml"); err == nil {
		t.Fatal("unknown format accepted")
	}
	if err := r.Write(&plain, Format("yaml"), false); err == nil {
		t.Fatal("Write accepted an unknown format")
	}
}

func TestList(t *testing.T) {
	list, err := List(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != len(Scenarios()) {
		t.Fatalf("listed %d scenarios, catalog has %d", len(list), len(Scenarios()))
	}
	got := list[0]
	if got.ID != "server-health" || got.Suite != SuiteCore || !slices.Equal(got.Steps, []string{"health-ok", "version-reported"}) || !slices.Equal(got.Tags, []string{TagRequired}) {
		t.Fatalf("server-health info = %+v", got)
	}

	list, err = List([]Suite{SuiteAuth}, nil)
	if err != nil || len(list) != 0 {
		t.Fatalf("auth list = %+v, %v", list, err)
	}
	var js bytes.Buffer
	if err := WriteList(&js, list, FormatJSON, false); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(js.String()) != "[]" {
		t.Fatalf("empty json list = %q", js.String())
	}
	var pretty bytes.Buffer
	if err := WriteList(&pretty, list, FormatPretty, false); err != nil {
		t.Fatal(err)
	}
	if pretty.String() != "no scenarios\n" {
		t.Fatalf("empty pretty list = %q", pretty.String())
	}

	if _, err := List([]Suite{"nope"}, nil); err == nil {
		t.Fatal("unknown suite accepted")
	}
	if err := WriteList(&js, nil, Format("yaml"), false); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestScenarioMetadata(t *testing.T) {
	seen := map[string]bool{}
	for _, sc := range Scenarios() {
		if sc.ID == "" || len(sc.Steps) == 0 {
			t.Fatalf("scenario %+v lacks an ID or steps", sc)
		}
		if seen[sc.ID] {
			t.Fatalf("duplicate scenario ID %s", sc.ID)
		}
		seen[sc.ID] = true
		if _, err := ParseSuite(string(sc.Suite)); err != nil {
			t.Fatalf("scenario %s: %v", sc.ID, err)
		}
		if (sc.Suite == SuiteSpec) != (sc.SpecRef != "") {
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
}
