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
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cucumber/godog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

// runCore runs the core suite's scenarios selected by the tag expression
// against the target, the way the command does, and returns godog's exit
// status and its step-by-step report.
func runCore(t *testing.T, target conformance.Target, tags string) (int, string) {
	t.Helper()
	return runFormat(t, target, tags, "pretty")
}

// runSpec is runCore for the spec suite.
func runSpec(t *testing.T, target conformance.Target, tags string) (int, string) {
	t.Helper()
	return runSuite(t, target, conformance.SuiteSpec, tags, "pretty")
}

// runFormat is runCore with the report in the named format.
func runFormat(t *testing.T, target conformance.Target, tags, format string) (int, string) {
	t.Helper()
	return runSuite(t, target, conformance.SuiteCore, tags, format)
}

// runSuite runs one suite's scenarios selected by the tag expression
// against the target and returns godog's exit status and its report in
// the named format.
func runSuite(t *testing.T, target conformance.Target, suite conformance.Suite, tags, format string) (int, string) {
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
			Paths:          []string{suite.Path()},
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

// TestFeaturesParse checks that each suite's directory, when it exists,
// holds feature files godog can parse with a scenario in each, so a typo
// in a feature file fails here and not at the target.
func TestFeaturesParse(t *testing.T) {
	for _, s := range conformance.Suites {
		features, err := godog.TestSuite{Options: &godog.Options{FS: conformance.Features, Paths: []string{s.Path()}}}.RetrieveFeatures()
		if err != nil && s != conformance.SuiteCore && s != conformance.SuiteSpec {
			continue // no scenarios yet
		}
		require.NoErrorf(t, err, "suite %s", s)
		for _, f := range features {
			assert.NotEmptyf(t, f.Pickles, "%s has no scenarios", f.Uri)
		}
	}
}

func TestUnreachableTargetIsNamed(t *testing.T) {
	status, out := runCore(t, unreachable(t), "")
	assert.Equalf(t, 1, status, "report:\n%s", out)
	assert.Contains(t, out, "target_unreachable")
}

func TestMissingBaseURLIsNamed(t *testing.T) {
	status, out := runCore(t, conformance.Target{}, "@health")
	assert.Equalf(t, 1, status, "report:\n%s", out)
	assert.Contains(t, out, "--base-url")
}
