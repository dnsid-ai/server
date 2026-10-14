package conformance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/dnsid-ai/server/conformance"
)

// The harness is tested with catalogues built here, so these tests say
// nothing about any real scenario: see the scenarios package for those.

func passing(id string, suite Suite, tags ...string) *Scenario {
	return &Scenario{ID: id, Suite: suite, Tags: tags, Steps: []Step{
		{Name: "check", Run: func(context.Context, *Target) error { return nil }},
	}}
}

func failing(id string, suite Suite, tags ...string) *Scenario {
	return &Scenario{ID: id, Suite: suite, Tags: tags, Steps: []Step{
		{Name: "first", Run: func(context.Context, *Target) error { return nil }},
		{Name: "check", Run: func(context.Context, *Target) error { return errors.New("the target answered 404") }},
		{Name: "never", Run: func(context.Context, *Target) error { return nil }},
	}}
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

func run(t *testing.T, opts Options) *Report {
	t.Helper()
	r, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRunStopsAtFirstFailure(t *testing.T) {
	r := run(t, Options{Suites: []Suite{SuiteCore}, Scenarios: []*Scenario{failing("demo", SuiteCore, TagRequired), passing("ok", SuiteCore)}})
	got := result(t, r, "demo")
	if got.Status != Fail || len(got.Steps) != 2 || got.Steps[1].Name != "check" || got.Steps[1].Detail != "the target answered 404" {
		t.Fatalf("failing scenario = %+v", got)
	}
	if result(t, r, "ok").Status != Pass {
		t.Fatal("a failure in one scenario stopped the next")
	}
	if !r.Failed() || r.Unreachable() {
		t.Fatalf("failed=%v unreachable=%v", r.Failed(), r.Unreachable())
	}
	if missing := r.RequiredNotPassed(); len(missing) != 1 || missing[0].ID != "demo" {
		t.Fatalf("RequiredNotPassed = %+v", missing)
	}
}

func TestSkipAndSuites(t *testing.T) {
	catalog := []*Scenario{passing("demo", SuiteCore, TagRequired), passing("other", SuiteAuth)}

	r := run(t, Options{Suites: []Suite{SuiteCore}, Skip: []string{"demo"}, Scenarios: catalog})
	got := result(t, r, "demo")
	if got.Status != Skipped || len(got.Steps) != 0 {
		t.Fatalf("skipped scenario = %+v", got)
	}
	if missing := r.RequiredNotPassed(); len(missing) != 1 {
		t.Fatalf("a skipped required scenario must be listed, got %+v", missing)
	}
	if len(r.Suites) != 1 || len(r.Suites[0].Scenarios) != 1 {
		t.Fatalf("a scenario from another suite ran: %+v", r.Suites)
	}

	if _, err := Run(context.Background(), Options{Suites: []Suite{"nope"}}); err == nil {
		t.Fatal("unknown suite accepted")
	}

	r = run(t, Options{Scenarios: catalog})
	if len(r.Suites) != len(Suites) || r.Suites[0].Name != SuiteSpec {
		t.Fatalf("default run covers %d suites starting with %s, want %d in table order", len(r.Suites), r.Suites[0].Name, len(Suites))
	}

	r = run(t, Options{Suites: []Suite{SuiteCore}})
	if len(r.Suites) != 1 || len(r.Suites[0].Scenarios) != 0 || r.Failed() {
		t.Fatalf("an empty catalogue should report an empty suite, got %+v", r.Suites)
	}
}

func TestStepPanicCleanupAndPrecondition(t *testing.T) {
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
	}, {
		ID:    "no-target",
		Suite: SuiteCore,
		Steps: []Step{{Name: "get", Run: func(ctx context.Context, t *Target) error {
			_, _, err := t.Get(ctx, "/health")
			return err
		}}},
	}}
	r := run(t, Options{Suites: []Suite{SuiteCore}, Scenarios: catalog})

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

	m := result(t, r, "no-target")
	if m.Status != Precondition || m.PreconditionCode != CodeMissingBaseURL {
		t.Fatalf("scenario without a base URL = %+v", m)
	}
	if r.Unreachable() {
		t.Fatal("neither a feature precondition nor a missing base URL is unreachability")
	}
}

func TestReportWriters(t *testing.T) {
	fixed := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	r := run(t, Options{
		Target:    Target{BaseURL: "http://registry.test"},
		Suites:    []Suite{SuiteCore, SuiteAuth},
		Scenarios: []*Scenario{failing("demo", SuiteCore, TagRequired)},
		Now:       func() time.Time { return fixed },
	})

	var js bytes.Buffer
	if err := r.Write(&js, FormatJSON, false); err != nil {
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

	var md bytes.Buffer
	if err := r.Write(&md, FormatMarkdown, false); err != nil {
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
}

func TestPrettyReport(t *testing.T) {
	r := run(t, Options{
		Target:    Target{BaseURL: "http://registry.test"},
		Suites:    []Suite{SuiteCore, SuiteAuth},
		Scenarios: []*Scenario{failing("demo", SuiteCore, TagRequired)},
	})

	var plain bytes.Buffer
	if err := r.Write(&plain, FormatPretty, false); err != nil {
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

	var colored bytes.Buffer
	if err := r.Write(&colored, FormatPretty, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(colored.String(), "\x1b[31mFAIL\x1b[0m") {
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
	catalog := []*Scenario{
		{ID: "record-published", Suite: SuiteSpec, SpecRef: "4.1", Steps: []Step{{Name: "resolve"}, {Name: "parse"}}},
		passing("demo", SuiteCore, TagRequired),
	}

	list, err := List(nil, catalog)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].ID != "record-published" || list[1].ID != "demo" {
		t.Fatalf("list in table order = %+v", list)
	}
	if !slices.Equal(list[0].Steps, []string{"resolve", "parse"}) || list[0].SpecRef != "4.1" || !slices.Equal(list[1].Tags, []string{TagRequired}) {
		t.Fatalf("list = %+v", list)
	}

	var pretty bytes.Buffer
	if err := WriteList(&pretty, list, FormatPretty, false); err != nil {
		t.Fatal(err)
	}
	if want := "spec\n  record-published  §4.1\n    resolve, parse\n\ncore\n  demo  required\n    check\n"; pretty.String() != want {
		t.Fatalf("pretty list = %q, want %q", pretty.String(), want)
	}
	var md bytes.Buffer
	if err := WriteList(&md, list, FormatMarkdown, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "| core | `demo` | - | required | check |") {
		t.Fatalf("markdown list:\n%s", md.String())
	}

	list, err = List([]Suite{SuiteAuth}, catalog)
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
	pretty.Reset()
	if err := WriteList(&pretty, list, FormatPretty, false); err != nil {
		t.Fatal(err)
	}
	if pretty.String() != "no scenarios\n" {
		t.Fatalf("empty pretty list = %q", pretty.String())
	}

	if _, err := List([]Suite{"nope"}, catalog); err == nil {
		t.Fatal("unknown suite accepted")
	}
	if err := WriteList(&js, nil, Format("yaml"), false); err == nil {
		t.Fatal("unknown format accepted")
	}
}
