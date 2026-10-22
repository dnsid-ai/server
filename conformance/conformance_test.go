package conformance_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cucumber/godog"

	"github.com/dnsid-ai/server/conformance"
)

// runCore runs the core suite's scenarios selected by the tag expression
// against the target, the way the command does, and returns godog's exit
// status and its step-by-step report.
func runCore(t *testing.T, target conformance.Target, tags string) (int, string) {
	t.Helper()
	return runFormat(t, target, tags, "pretty")
}

// runFormat is runCore with the report in the named format.
func runFormat(t *testing.T, target conformance.Target, tags, format string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	status := godog.TestSuite{
		Name:                "test",
		ScenarioInitializer: conformance.Steps,
		Options: &godog.Options{
			Format:         format,
			Output:         &out,
			NoColors:       true,
			Strict:         true,
			FS:             conformance.Features,
			Paths:          []string{conformance.SuiteCore.Path()},
			Tags:           tags,
			DefaultContext: conformance.WithTarget(context.Background(), &target),
		},
	}.Run()
	return status, out.String()
}

func unreachable(t *testing.T) conformance.Target {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	return conformance.Target{BaseURL: url}
}

// TestEverySuiteHasAPath checks that each suite's directory, when it
// exists, holds feature files godog can parse, so a typo in a feature
// file fails here and not at the target.
func TestFeaturesParse(t *testing.T) {
	for _, s := range conformance.Suites {
		features, err := godog.TestSuite{Options: &godog.Options{FS: conformance.Features, Paths: []string{s.Path()}}}.RetrieveFeatures()
		if err != nil {
			if s == conformance.SuiteCore {
				t.Fatalf("suite %s: %v", s, err)
			}
			continue // no scenarios yet
		}
		for _, f := range features {
			if len(f.Pickles) == 0 {
				t.Errorf("%s has no scenarios", f.Uri)
			}
		}
	}
}

func TestUnreachableTargetIsNamed(t *testing.T) {
	status, out := runCore(t, unreachable(t), "")
	if status != 1 {
		t.Errorf("status = %d, want 1\n%s", status, out)
	}
	if !bytes.Contains([]byte(out), []byte("target_unreachable")) {
		t.Errorf("report does not name the unreachable target:\n%s", out)
	}
}

func TestMissingBaseURLIsNamed(t *testing.T) {
	status, out := runCore(t, conformance.Target{}, "@health")
	if status != 1 {
		t.Errorf("status = %d, want 1\n%s", status, out)
	}
	if !bytes.Contains([]byte(out), []byte("--base-url")) {
		t.Errorf("report does not say --base-url is missing:\n%s", out)
	}
}
