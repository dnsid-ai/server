package conformance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	require.FailNowf(t, "scenario not in report", "scenario %s not in report", id)
	return conformance.Result{}
}

func mustRun(t *testing.T, opts conformance.Options) *conformance.Report {
	t.Helper()
	r, err := conformance.Run(t.Context(), opts)
	require.NoError(t, err)
	return r
}

func core(scs ...*conformance.Scenario) conformance.Options {
	return conformance.Options{Suites: []conformance.Suite{conformance.SuiteCore}, Scenarios: scs}
}

func TestRunStopsAtFirstFailure(t *testing.T) {
	r := mustRun(t, core(failing("demo", conformance.SuiteCore, conformance.TagRequired), passing("ok", conformance.SuiteCore)))
	got := result(t, r, "demo")
	assert.Equal(t, conformance.Fail, got.Status)
	require.Len(t, got.Steps, 2)
	assert.Equal(t, "check", got.Steps[1].Name)
	assert.Equal(t, "the target answered 404", got.Steps[1].Detail)
	assert.Equal(t, conformance.Pass, result(t, r, "ok").Status, "a failure in one scenario stopped the next")
	assert.True(t, r.Failed())
	assert.False(t, r.Unreachable())
	missing := r.RequiredNotPassed()
	require.Len(t, missing, 1)
	assert.Equal(t, "demo", missing[0].ID)
}

func TestSuitesAndSkip(t *testing.T) {
	catalog := []*conformance.Scenario{passing("demo", conformance.SuiteCore, conformance.TagRequired), passing("other", conformance.SuiteAuth)}

	t.Run("skip is reported with empty steps", func(t *testing.T) {
		r := mustRun(t, conformance.Options{Suites: []conformance.Suite{conformance.SuiteCore}, Skip: []string{"demo"}, Scenarios: catalog})
		got := result(t, r, "demo")
		assert.Equal(t, conformance.Skipped, got.Status)
		assert.NotNil(t, got.Steps)
		assert.Empty(t, got.Steps)
		assert.Len(t, r.RequiredNotPassed(), 1, "a skipped required scenario must be listed")
		var js bytes.Buffer
		require.NoError(t, r.WriteJSON(&js))
		assert.Contains(t, js.String(), `"steps": []`, "skipped scenario should serialise empty steps")
	})

	t.Run("unknown skip is an error", func(t *testing.T) {
		_, err := conformance.Run(t.Context(), conformance.Options{Skip: []string{"dem"}, Scenarios: catalog})
		assert.ErrorContains(t, err, `"dem"`)
	})

	t.Run("only the chosen suite runs", func(t *testing.T) {
		r := mustRun(t, conformance.Options{Suites: []conformance.Suite{conformance.SuiteCore}, Scenarios: catalog})
		require.Len(t, r.Suites, 1)
		assert.Len(t, r.Suites[0].Scenarios, 1, "a scenario from another suite ran")
	})

	t.Run("unknown suite is an error", func(t *testing.T) {
		_, err := conformance.Run(t.Context(), conformance.Options{Suites: []conformance.Suite{"nope"}})
		assert.Error(t, err, "unknown suite accepted")
	})

	t.Run("default is every suite in table order", func(t *testing.T) {
		r := mustRun(t, conformance.Options{Scenarios: catalog})
		require.Len(t, r.Suites, len(conformance.Suites))
		assert.Equal(t, conformance.SuiteSpec, r.Suites[0].Name)
	})

	t.Run("a suite named twice runs once", func(t *testing.T) {
		runs := 0
		counting := &conformance.Scenario{ID: "counting", Suite: conformance.SuiteCore, Steps: []conformance.Step{
			{Name: "count", Run: func(context.Context, *conformance.Target) error { runs++; return nil }},
		}}
		r := mustRun(t, conformance.Options{Suites: []conformance.Suite{conformance.SuiteCore, conformance.SuiteAuth, conformance.SuiteCore}, Scenarios: []*conformance.Scenario{counting}})
		assert.Equal(t, 1, runs)
		require.Len(t, r.Suites, 2)
		assert.Equal(t, conformance.SuiteCore, r.Suites[0].Name)
		assert.Equal(t, conformance.SuiteAuth, r.Suites[1].Name)
	})

	t.Run("an empty catalogue reports an empty suite", func(t *testing.T) {
		r := mustRun(t, conformance.Options{Suites: []conformance.Suite{conformance.SuiteCore}})
		require.Len(t, r.Suites, 1)
		assert.Empty(t, r.Suites[0].Scenarios)
		assert.False(t, r.Failed())
	})
}

func TestCancelledContextEndsTheRun(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	ran := 0
	stopper := &conformance.Scenario{ID: "stopper", Suite: conformance.SuiteCore, Steps: []conformance.Step{
		{Name: "cancel", Run: func(context.Context, *conformance.Target) error { ran++; cancel(); return nil }},
	}}
	r, err := conformance.Run(ctx, core(stopper, passing("after", conformance.SuiteCore)))
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, ran)
	require.NotNil(t, r)
	assert.Len(t, r.Suites[0].Scenarios, 1)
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
		assert.Equal(t, conformance.Fail, got.Status)
		require.Len(t, got.Steps, 2)
		assert.Equal(t, "boom", got.Steps[0].Name)
		assert.Contains(t, got.Steps[0].Detail, "kaboom")
		assert.Equal(t, "cleanup", got.Steps[1].Name)
		assert.True(t, cleaned, "cleanup did not run after a failed step")
	})

	t.Run("a failed cleanup fails the scenario", func(t *testing.T) {
		sc := passing("cleanup-fails", conformance.SuiteCore)
		sc.Cleanup = func(context.Context, *conformance.Target) error { return errors.New("could not delete the agent") }
		got := result(t, mustRun(t, core(sc)), "cleanup-fails")
		assert.Equal(t, conformance.Fail, got.Status)
		require.NotEmpty(t, got.Steps)
		assert.Equal(t, "cleanup", got.Steps[len(got.Steps)-1].Name)
	})

	t.Run("a precondition in cleanup is the outcome when the steps passed", func(t *testing.T) {
		sc := passing("cleanup-gone", conformance.SuiteCore)
		sc.Cleanup = func(context.Context, *conformance.Target) error {
			return conformance.Preconditionf(conformance.CodeTargetUnreachable, "gone")
		}
		r := mustRun(t, core(sc))
		got := result(t, r, "cleanup-gone")
		assert.Equal(t, conformance.Precondition, got.Status)
		assert.Equal(t, conformance.CodeTargetUnreachable, got.PreconditionCode)
		assert.True(t, r.Unreachable())
	})

	t.Run("a precondition in cleanup does not hide a failed step", func(t *testing.T) {
		sc := failing("fails-then-gone", conformance.SuiteCore)
		sc.Cleanup = func(context.Context, *conformance.Target) error { return conformance.Preconditionf("gone", "x") }
		got := result(t, mustRun(t, core(sc)), "fails-then-gone")
		assert.Equal(t, conformance.Fail, got.Status)
		assert.Empty(t, got.PreconditionCode)
	})

	t.Run("a feature precondition", func(t *testing.T) {
		sc := &conformance.Scenario{ID: "needs-feature", Suite: conformance.SuiteCore, Steps: []conformance.Step{
			{Name: "gated", Run: func(context.Context, *conformance.Target) error {
				return conformance.Preconditionf("self_managed_disabled", "target refused self-managed registration")
			}},
		}}
		r := mustRun(t, core(sc))
		got := result(t, r, "needs-feature")
		assert.Equal(t, conformance.Precondition, got.Status)
		assert.Equal(t, "self_managed_disabled", got.PreconditionCode)
		assert.False(t, r.Unreachable())
	})
}

func TestTransportClassification(t *testing.T) {
	t.Run("no base URL is a precondition", func(t *testing.T) {
		r := mustRun(t, core(fetching("no-target")))
		got := result(t, r, "no-target")
		assert.Equal(t, conformance.Precondition, got.Status)
		assert.Equal(t, conformance.CodeMissingBaseURL, got.PreconditionCode)
		assert.False(t, r.Unreachable())
	})

	t.Run("connection refused is unreachable", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close()
		opts := core(fetching("refused"))
		opts.Target = conformance.Target{BaseURL: url}
		r := mustRun(t, opts)
		got := result(t, r, "refused")
		assert.Equal(t, conformance.Precondition, got.Status)
		assert.Equal(t, conformance.CodeTargetUnreachable, got.PreconditionCode)
		assert.True(t, r.Unreachable())
	})

	t.Run("a malformed response is a failure", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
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
		assert.Equal(t, conformance.Fail, got.Status)
		assert.False(t, r.Unreachable())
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
		require.NoError(t, r.Write(&js, conformance.FormatJSON, false))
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
		require.NoError(t, json.Unmarshal(js.Bytes(), &decoded))
		assert.WithinDuration(t, fixed, decoded.GeneratedAt, 0)
		assert.Equal(t, "http://registry.test", decoded.Target)
		require.Len(t, decoded.Suites, 2)
		assert.Equal(t, "core", decoded.Suites[0].Name)
		assert.Equal(t, "auth", decoded.Suites[1].Name)
		require.Len(t, decoded.Suites[0].Scenarios, 1)
		sc := decoded.Suites[0].Scenarios[0]
		assert.Equal(t, "demo", sc.ID)
		assert.Equal(t, "FAIL", sc.Status)
		require.Len(t, sc.Steps, 2)
		assert.Equal(t, "check", sc.Steps[1].Name)
		assert.Empty(t, decoded.Suites[1].Scenarios, "auth suite has scenarios")
	})

	t.Run("markdown", func(t *testing.T) {
		var md bytes.Buffer
		require.NoError(t, r.Write(&md, conformance.FormatMarkdown, false))
		for _, want := range []string{
			"## Required scenarios that did not pass",
			"## Suite `core`",
			"| `demo` | FAIL | check | the target answered 404 |",
			"## Suite `auth`",
			"No scenarios.",
		} {
			assert.Contains(t, md.String(), want)
		}
	})

	t.Run("pretty", func(t *testing.T) {
		var plain bytes.Buffer
		require.NoError(t, r.Write(&plain, conformance.FormatPretty, false))
		for _, want := range []string{
			"dnsid-conformance target http://registry.test",
			"\ncore\n  demo  FAIL  check: the target answered 404\n",
			"\nauth\n  no scenarios\n",
			"\nrequired scenarios that did not pass\n  demo  FAIL",
			"\n0 passed, 1 failed, 0 precondition, 0 skipped\n",
		} {
			assert.Contains(t, plain.String(), want)
		}
		assert.NotContains(t, plain.String(), "\x1b[", "plain report contains escape sequences")
	})

	t.Run("pretty with colour", func(t *testing.T) {
		var colored bytes.Buffer
		require.NoError(t, r.Write(&colored, conformance.FormatPretty, true))
		assert.Contains(t, colored.String(), "\x1b[31mFAIL\x1b[0m", "coloured report does not paint FAIL red")
	})

	t.Run("unknown format", func(t *testing.T) {
		_, err := conformance.ParseFormat("yaml")
		assert.Error(t, err, "ParseFormat accepted yaml")
		assert.Error(t, r.Write(&bytes.Buffer{}, conformance.Format("yaml"), false), "Write accepted an unknown format")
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
		require.NoError(t, err)
		require.Len(t, list, 3)
		assert.Equal(t, "record-published", list[0].ID)
		assert.Equal(t, "demo", list[1].ID)
		assert.Equal(t, "no-steps", list[2].ID)
		assert.Equal(t, []string{"resolve", "parse"}, list[0].Steps)
		assert.Equal(t, "4.1", list[0].SpecRef)
		assert.Equal(t, []string{conformance.TagRequired}, list[1].Tags)
		assert.NotNil(t, list[2].Steps, "a scenario without steps should list empty steps, not nil")
	})

	t.Run("a suite named twice is listed once", func(t *testing.T) {
		list, err := conformance.List([]conformance.Suite{conformance.SuiteCore, conformance.SuiteCore}, catalog)
		require.NoError(t, err)
		assert.Len(t, list, 1)
	})

	t.Run("pretty", func(t *testing.T) {
		list, err := conformance.List([]conformance.Suite{conformance.SuiteSpec, conformance.SuiteCore}, catalog)
		require.NoError(t, err)
		var pretty bytes.Buffer
		require.NoError(t, conformance.WriteList(&pretty, list, conformance.FormatPretty, false))
		assert.Equal(t, "spec\n  record-published  §4.1\n    resolve, parse\n\ncore\n  demo  required\n    check\n", pretty.String())
	})

	t.Run("markdown", func(t *testing.T) {
		list, err := conformance.List(nil, catalog)
		require.NoError(t, err)
		var md bytes.Buffer
		require.NoError(t, conformance.WriteList(&md, list, conformance.FormatMarkdown, false))
		assert.Contains(t, md.String(), "| core | `demo` | - | required | check |")
	})

	t.Run("empty", func(t *testing.T) {
		list, err := conformance.List([]conformance.Suite{conformance.SuiteOIDC}, catalog)
		require.NoError(t, err)
		assert.Empty(t, list)
		var js bytes.Buffer
		require.NoError(t, conformance.WriteList(&js, list, conformance.FormatJSON, false))
		assert.Equal(t, "[]", strings.TrimSpace(js.String()))
		var pretty bytes.Buffer
		require.NoError(t, conformance.WriteList(&pretty, list, conformance.FormatPretty, false))
		assert.Equal(t, "no scenarios\n", pretty.String())
	})

	t.Run("errors", func(t *testing.T) {
		_, err := conformance.List([]conformance.Suite{"nope"}, catalog)
		assert.Error(t, err, "unknown suite accepted")
		assert.Error(t, conformance.WriteList(&bytes.Buffer{}, nil, conformance.Format("yaml"), false), "unknown format accepted")
	})
}
