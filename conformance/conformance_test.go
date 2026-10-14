package conformance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dnsid-ai/server/conformance"
)

// The harness is tested with catalogues built here, so these tests say
// nothing about any real scenario: see the scenarios package for those.

func passing(id string, suite conformance.Suite, tags ...string) *conformance.Scenario {
	return &conformance.Scenario{ID: id, Suite: suite, Tags: tags, Steps: []conformance.Step{
		{Name: "check", Run: func(context.Context, *conformance.Target) error { return nil }},
	}}
}

func failing(id string, suite conformance.Suite, tags ...string) *conformance.Scenario {
	return &conformance.Scenario{ID: id, Suite: suite, Tags: tags, Steps: []conformance.Step{
		{Name: "first", Run: func(context.Context, *conformance.Target) error { return nil }},
		{Name: "check", Run: func(context.Context, *conformance.Target) error { return errors.New("the target answered 404") }},
		{Name: "never", Run: func(context.Context, *conformance.Target) error { return nil }},
	}}
}

// fetching returns a scenario whose one step fetches /health through the
// target, for exercising the transport classification.
func fetching(id string) *conformance.Scenario {
	return &conformance.Scenario{ID: id, Suite: conformance.SuiteCore, Steps: []conformance.Step{
		{Name: "get", Run: func(ctx context.Context, t *conformance.Target) error {
			_, _, err := t.Get(ctx, "/health")
			return err
		}},
	}}
}

func result(t *testing.T, r *conformance.Report, id string) conformance.Result {
	t.Helper()
	for _, s := range r.Suites {
		for _, sc := range s.Scenarios {
			if sc.ID == id {
				return sc
			}
		}
	}
	t.Fatalf("scenario %s not in report", id)
	return conformance.Result{}
}

func mustRun(t *testing.T, opts conformance.Options) *conformance.Report {
	t.Helper()
	r, err := conformance.Run(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func core(scs ...*conformance.Scenario) conformance.Options {
	return conformance.Options{Suites: []conformance.Suite{conformance.SuiteCore}, Scenarios: scs}
}

func TestRunStopsAtFirstFailure(t *testing.T) {
	r := mustRun(t, core(failing("demo", conformance.SuiteCore, conformance.TagRequired), passing("ok", conformance.SuiteCore)))
	got := result(t, r, "demo")
	if got.Status != conformance.Fail || len(got.Steps) != 2 || got.Steps[1].Name != "check" || got.Steps[1].Detail != "the target answered 404" {
		t.Fatalf("failing scenario = %+v", got)
	}
	if result(t, r, "ok").Status != conformance.Pass {
		t.Fatal("a failure in one scenario stopped the next")
	}
	if !r.Failed() || r.Unreachable() {
		t.Fatalf("failed=%v unreachable=%v", r.Failed(), r.Unreachable())
	}
	if missing := r.RequiredNotPassed(); len(missing) != 1 || missing[0].ID != "demo" {
		t.Fatalf("RequiredNotPassed = %+v", missing)
	}
}

func TestSuitesAndSkip(t *testing.T) {
	catalog := []*conformance.Scenario{passing("demo", conformance.SuiteCore, conformance.TagRequired), passing("other", conformance.SuiteAuth)}

	t.Run("skip is reported with empty steps", func(t *testing.T) {
		r := mustRun(t, conformance.Options{Suites: []conformance.Suite{conformance.SuiteCore}, Skip: []string{"demo"}, Scenarios: catalog})
		got := result(t, r, "demo")
		if got.Status != conformance.Skipped || got.Steps == nil || len(got.Steps) != 0 {
			t.Fatalf("skipped scenario = %+v", got)
		}
		if missing := r.RequiredNotPassed(); len(missing) != 1 {
			t.Fatalf("a skipped required scenario must be listed, got %+v", missing)
		}
		var js bytes.Buffer
		if err := r.WriteJSON(&js); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(js.String(), `"steps": []`) {
			t.Fatalf("skipped scenario should serialise empty steps:\n%s", js.String())
		}
	})

	t.Run("unknown skip is an error", func(t *testing.T) {
		_, err := conformance.Run(t.Context(), conformance.Options{Skip: []string{"dem"}, Scenarios: catalog})
		if err == nil || !strings.Contains(err.Error(), `"dem"`) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("only the chosen suite runs", func(t *testing.T) {
		r := mustRun(t, conformance.Options{Suites: []conformance.Suite{conformance.SuiteCore}, Scenarios: catalog})
		if len(r.Suites) != 1 || len(r.Suites[0].Scenarios) != 1 {
			t.Fatalf("a scenario from another suite ran: %+v", r.Suites)
		}
	})

	t.Run("unknown suite is an error", func(t *testing.T) {
		if _, err := conformance.Run(t.Context(), conformance.Options{Suites: []conformance.Suite{"nope"}}); err == nil {
			t.Fatal("unknown suite accepted")
		}
	})

	t.Run("default is every suite in table order", func(t *testing.T) {
		r := mustRun(t, conformance.Options{Scenarios: catalog})
		if len(r.Suites) != len(conformance.Suites) || r.Suites[0].Name != conformance.SuiteSpec {
			t.Fatalf("got %d suites starting with %s", len(r.Suites), r.Suites[0].Name)
		}
	})

	t.Run("a suite named twice runs once", func(t *testing.T) {
		runs := 0
		counting := &conformance.Scenario{ID: "counting", Suite: conformance.SuiteCore, Steps: []conformance.Step{
			{Name: "count", Run: func(context.Context, *conformance.Target) error { runs++; return nil }},
		}}
		r := mustRun(t, conformance.Options{Suites: []conformance.Suite{conformance.SuiteCore, conformance.SuiteAuth, conformance.SuiteCore}, Scenarios: []*conformance.Scenario{counting}})
		if runs != 1 || len(r.Suites) != 2 || r.Suites[0].Name != conformance.SuiteCore || r.Suites[1].Name != conformance.SuiteAuth {
			t.Fatalf("runs=%d suites=%+v", runs, r.Suites)
		}
	})

	t.Run("an empty catalogue reports an empty suite", func(t *testing.T) {
		r := mustRun(t, conformance.Options{Suites: []conformance.Suite{conformance.SuiteCore}})
		if len(r.Suites) != 1 || len(r.Suites[0].Scenarios) != 0 || r.Failed() {
			t.Fatalf("got %+v", r.Suites)
		}
	})
}

func TestCancelledContextEndsTheRun(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	ran := 0
	stopper := &conformance.Scenario{ID: "stopper", Suite: conformance.SuiteCore, Steps: []conformance.Step{
		{Name: "cancel", Run: func(context.Context, *conformance.Target) error { ran++; cancel(); return nil }},
	}}
	r, err := conformance.Run(ctx, core(stopper, passing("after", conformance.SuiteCore)))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if ran != 1 || r == nil || len(r.Suites[0].Scenarios) != 1 {
		t.Fatalf("ran=%d report=%+v", ran, r)
	}
}

func TestStepOutcomes(t *testing.T) {
	t.Run("a panic is a failure and cleanup still runs", func(t *testing.T) {
		var cleaned bool
		sc := &conformance.Scenario{
			ID:    "panics",
			Suite: conformance.SuiteCore,
			Steps: []conformance.Step{
				{Name: "boom", Run: func(context.Context, *conformance.Target) error { panic("kaboom") }},
				{Name: "never", Run: func(context.Context, *conformance.Target) error { return nil }},
			},
			Cleanup: func(context.Context, *conformance.Target) error { cleaned = true; return nil },
		}
		got := result(t, mustRun(t, core(sc)), "panics")
		if got.Status != conformance.Fail || len(got.Steps) != 2 || got.Steps[0].Name != "boom" || !strings.Contains(got.Steps[0].Detail, "kaboom") || got.Steps[1].Name != "cleanup" {
			t.Fatalf("got %+v", got)
		}
		if !cleaned {
			t.Fatal("cleanup did not run after a failed step")
		}
	})

	t.Run("a failed cleanup fails the scenario", func(t *testing.T) {
		sc := passing("cleanup-fails", conformance.SuiteCore)
		sc.Cleanup = func(context.Context, *conformance.Target) error { return errors.New("could not delete the agent") }
		got := result(t, mustRun(t, core(sc)), "cleanup-fails")
		if got.Status != conformance.Fail || got.Steps[len(got.Steps)-1].Name != "cleanup" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("a precondition in cleanup is the outcome when the steps passed", func(t *testing.T) {
		sc := passing("cleanup-gone", conformance.SuiteCore)
		sc.Cleanup = func(context.Context, *conformance.Target) error {
			return conformance.Preconditionf(conformance.CodeTargetUnreachable, "gone")
		}
		r := mustRun(t, core(sc))
		got := result(t, r, "cleanup-gone")
		if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeTargetUnreachable || !r.Unreachable() {
			t.Fatalf("got %+v unreachable=%v", got, r.Unreachable())
		}
	})

	t.Run("a precondition in cleanup does not hide a failed step", func(t *testing.T) {
		sc := failing("fails-then-gone", conformance.SuiteCore)
		sc.Cleanup = func(context.Context, *conformance.Target) error { return conformance.Preconditionf("gone", "x") }
		got := result(t, mustRun(t, core(sc)), "fails-then-gone")
		if got.Status != conformance.Fail || got.PreconditionCode != "" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("a feature precondition", func(t *testing.T) {
		sc := &conformance.Scenario{ID: "needs-feature", Suite: conformance.SuiteCore, Steps: []conformance.Step{
			{Name: "gated", Run: func(context.Context, *conformance.Target) error {
				return conformance.Preconditionf("self_managed_disabled", "target refused self-managed registration")
			}},
		}}
		r := mustRun(t, core(sc))
		got := result(t, r, "needs-feature")
		if got.Status != conformance.Precondition || got.PreconditionCode != "self_managed_disabled" || r.Unreachable() {
			t.Fatalf("got %+v unreachable=%v", got, r.Unreachable())
		}
	})
}

func TestTransportClassification(t *testing.T) {
	t.Run("no base URL is a precondition", func(t *testing.T) {
		r := mustRun(t, core(fetching("no-target")))
		got := result(t, r, "no-target")
		if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeMissingBaseURL || r.Unreachable() {
			t.Fatalf("got %+v unreachable=%v", got, r.Unreachable())
		}
	})

	t.Run("connection refused is unreachable", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close()
		opts := core(fetching("refused"))
		opts.Target = conformance.Target{BaseURL: url}
		r := mustRun(t, opts)
		got := result(t, r, "refused")
		if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeTargetUnreachable || !r.Unreachable() {
			t.Fatalf("got %+v unreachable=%v", got, r.Unreachable())
		}
	})

	t.Run("a malformed response is a failure", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = conn.Write([]byte("garbage\r\n\r\n"))
				conn.Close()
			}
		}()
		opts := core(fetching("garbage"))
		opts.Target = conformance.Target{BaseURL: "http://" + ln.Addr().String()}
		r := mustRun(t, opts)
		got := result(t, r, "garbage")
		if got.Status != conformance.Fail || r.Unreachable() {
			t.Fatalf("got %+v unreachable=%v", got, r.Unreachable())
		}
	})
}

func TestReportWriters(t *testing.T) {
	fixed := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	r := mustRun(t, conformance.Options{
		Target:    conformance.Target{BaseURL: "http://registry.test"},
		Suites:    []conformance.Suite{conformance.SuiteCore, conformance.SuiteAuth},
		Scenarios: []*conformance.Scenario{failing("demo", conformance.SuiteCore, conformance.TagRequired)},
		Now:       func() time.Time { return fixed },
	})

	t.Run("json", func(t *testing.T) {
		var js bytes.Buffer
		if err := r.Write(&js, conformance.FormatJSON, false); err != nil {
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
		if !decoded.GeneratedAt.Equal(fixed) || decoded.Target != "http://registry.test" {
			t.Fatalf("header = %+v", decoded)
		}
		if len(decoded.Suites) != 2 || decoded.Suites[0].Name != "core" || decoded.Suites[1].Name != "auth" {
			t.Fatalf("suites = %+v", decoded.Suites)
		}
		sc := decoded.Suites[0].Scenarios[0]
		if sc.ID != "demo" || sc.Status != "FAIL" || len(sc.Steps) != 2 || sc.Steps[1].Name != "check" {
			t.Fatalf("scenario = %+v", sc)
		}
		if len(decoded.Suites[1].Scenarios) != 0 {
			t.Fatalf("auth suite has scenarios: %+v", decoded.Suites[1].Scenarios)
		}
	})

	t.Run("markdown", func(t *testing.T) {
		var md bytes.Buffer
		if err := r.Write(&md, conformance.FormatMarkdown, false); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"## Required scenarios that did not pass",
			"## Suite `core`",
			"| `demo` | FAIL | check | the target answered 404 |",
			"## Suite `auth`",
			"No scenarios.",
		} {
			if !strings.Contains(md.String(), want) {
				t.Fatalf("markdown lacks %q:\n%s", want, md.String())
			}
		}
	})

	t.Run("pretty", func(t *testing.T) {
		var plain bytes.Buffer
		if err := r.Write(&plain, conformance.FormatPretty, false); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"dnsid-conformance target http://registry.test",
			"\ncore\n  demo  FAIL  check: the target answered 404\n",
			"\nauth\n  no scenarios\n",
			"\nrequired scenarios that did not pass\n  demo  FAIL",
			"\n0 passed, 1 failed, 0 precondition, 0 skipped\n",
		} {
			if !strings.Contains(plain.String(), want) {
				t.Fatalf("pretty report lacks %q:\n%s", want, plain.String())
			}
		}
		if strings.Contains(plain.String(), "\x1b[") {
			t.Fatal("plain report contains escape sequences")
		}
	})

	t.Run("pretty with colour", func(t *testing.T) {
		var colored bytes.Buffer
		if err := r.Write(&colored, conformance.FormatPretty, true); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(colored.String(), "\x1b[31mFAIL\x1b[0m") {
			t.Fatalf("coloured report does not paint FAIL red:\n%q", colored.String())
		}
	})

	t.Run("unknown format", func(t *testing.T) {
		if _, err := conformance.ParseFormat("yaml"); err == nil {
			t.Fatal("ParseFormat accepted yaml")
		}
		if err := r.Write(&bytes.Buffer{}, conformance.Format("yaml"), false); err == nil {
			t.Fatal("Write accepted an unknown format")
		}
	})
}

func TestList(t *testing.T) {
	catalog := []*conformance.Scenario{
		{ID: "record-published", Suite: conformance.SuiteSpec, SpecRef: "4.1", Steps: []conformance.Step{{Name: "resolve"}, {Name: "parse"}}},
		passing("demo", conformance.SuiteCore, conformance.TagRequired),
		{ID: "no-steps", Suite: conformance.SuiteAuth},
	}

	t.Run("table order and metadata", func(t *testing.T) {
		list, err := conformance.List(nil, catalog)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 3 || list[0].ID != "record-published" || list[1].ID != "demo" || list[2].ID != "no-steps" {
			t.Fatalf("list = %+v", list)
		}
		if !slices.Equal(list[0].Steps, []string{"resolve", "parse"}) || list[0].SpecRef != "4.1" || !slices.Equal(list[1].Tags, []string{conformance.TagRequired}) {
			t.Fatalf("list = %+v", list)
		}
		if list[2].Steps == nil {
			t.Fatal("a scenario without steps should list empty steps, not nil")
		}
	})

	t.Run("a suite named twice is listed once", func(t *testing.T) {
		list, err := conformance.List([]conformance.Suite{conformance.SuiteCore, conformance.SuiteCore}, catalog)
		if err != nil || len(list) != 1 {
			t.Fatalf("list = %+v, %v", list, err)
		}
	})

	t.Run("pretty", func(t *testing.T) {
		list, err := conformance.List([]conformance.Suite{conformance.SuiteSpec, conformance.SuiteCore}, catalog)
		if err != nil {
			t.Fatal(err)
		}
		var pretty bytes.Buffer
		if err := conformance.WriteList(&pretty, list, conformance.FormatPretty, false); err != nil {
			t.Fatal(err)
		}
		if want := "spec\n  record-published  §4.1\n    resolve, parse\n\ncore\n  demo  required\n    check\n"; pretty.String() != want {
			t.Fatalf("pretty list = %q, want %q", pretty.String(), want)
		}
	})

	t.Run("markdown", func(t *testing.T) {
		list, err := conformance.List(nil, catalog)
		if err != nil {
			t.Fatal(err)
		}
		var md bytes.Buffer
		if err := conformance.WriteList(&md, list, conformance.FormatMarkdown, false); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(md.String(), "| core | `demo` | - | required | check |") {
			t.Fatalf("markdown list:\n%s", md.String())
		}
	})

	t.Run("empty", func(t *testing.T) {
		list, err := conformance.List([]conformance.Suite{conformance.SuiteOIDC}, catalog)
		if err != nil || len(list) != 0 {
			t.Fatalf("list = %+v, %v", list, err)
		}
		var js bytes.Buffer
		if err := conformance.WriteList(&js, list, conformance.FormatJSON, false); err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(js.String()) != "[]" {
			t.Fatalf("empty json list = %q", js.String())
		}
		var pretty bytes.Buffer
		if err := conformance.WriteList(&pretty, list, conformance.FormatPretty, false); err != nil {
			t.Fatal(err)
		}
		if pretty.String() != "no scenarios\n" {
			t.Fatalf("empty pretty list = %q", pretty.String())
		}
	})

	t.Run("errors", func(t *testing.T) {
		if _, err := conformance.List([]conformance.Suite{"nope"}, catalog); err == nil {
			t.Fatal("unknown suite accepted")
		}
		if err := conformance.WriteList(&bytes.Buffer{}, nil, conformance.Format("yaml"), false); err == nil {
			t.Fatal("unknown format accepted")
		}
	})
}
