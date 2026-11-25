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
	"testing"

	"github.com/cucumber/godog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

func TestPrettyReport(t *testing.T) {
	t.Run("every scenario passes", func(t *testing.T) {
		target := stubRegistry(t, jsonHandler(`{"status":"ok"}`), jsonHandler(`{"version":"dev"}`))
		status, out := runFormat(t, target, healthTags, conformance.FormatPretty)
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Equal(t, "core\n  server-health\n    health   PASS\n    version  PASS\n\n2 passed, 0 failed, 0 skipped\n", out)
	})

	t.Run("a failure names the step and the fault", func(t *testing.T) {
		target := stubRegistry(t, jsonHandler(`{"status":"degraded"}`), jsonHandler(`{"version":"dev"}`))
		status, out := runFormat(t, target, healthTags, conformance.FormatPretty)
		require.Equalf(t, 1, status, "report:\n%s", out)
		assert.Equal(t, "core\n  server-health\n"+
			"    health   FAIL  the registry answers 200 with: GET /health returned status \"degraded\", want \"ok\"\n"+
			"    version  PASS\n"+
			"\nscenarios that did not pass\n"+
			"  health   FAIL  the registry answers 200 with: GET /health returned status \"degraded\", want \"ok\"\n"+
			"\n1 passed, 1 failed, 0 skipped\n", out)
	})

	t.Run("a scenario the run never reached is not a pass", func(t *testing.T) {
		target := stubRegistry(t, jsonHandler(`{"status":"degraded"}`), jsonHandler(`{"version":"dev"}`))
		var out bytes.Buffer
		status := godog.TestSuite{
			Name:                "test",
			ScenarioInitializer: conformance.Steps,
			Options: &godog.Options{
				Format: conformance.FormatPretty, Output: &out, NoColors: true, Strict: true, StopOnFailure: true,
				FS: conformance.Features, Paths: []string{conformance.SuiteCore.Path()}, Tags: healthTags,
				DefaultContext: conformance.WithTarget(context.Background(), &target),
			},
		}.Run()
		require.Equalf(t, 1, status, "report:\n%s", out.String())
		assert.Contains(t, out.String(), "    version  NOT RUN\n")
		assert.Contains(t, out.String(), "\n0 passed, 1 failed, 0 skipped, 1 not run\n")
	})

	t.Run("a skip is a skip", func(t *testing.T) {
		stub := &stubRegistrar{create: answer{http.StatusForbidden, `{"error":"self_managed_disabled","message":"managed agents only"}`}}
		status, out := runFormat(t, stub.target(t), registerTags, conformance.FormatPretty)
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "    register             SKIPPED\n    status-provisioning  SKIPPED\n    status-unknown       PASS\n")
		assert.Contains(t, out, "\n1 passed, 0 failed, 2 skipped\n")
	})

}
