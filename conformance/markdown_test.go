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
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

func TestMarkdownReport(t *testing.T) {
	t.Run("every scenario passes", func(t *testing.T) {
		target := stubRegistry(t, jsonHandler(`{"status":"ok"}`), jsonHandler(`{"version":"dev"}`))
		status, out := runFormat(t, target, healthTags, conformance.FormatMarkdown)
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "# DNSid conformance report\n\n2 scenarios: 2 passed, 0 failed, 0 skipped\n\n## core: 2/2 passed\n\n")
		assert.Contains(t, out, "| server-health | the server reports it is healthy | PASS | - | - |\n")
		assert.NotContains(t, out, "did not pass")
	})

	t.Run("a failure names the step and the fault first", func(t *testing.T) {
		target := stubRegistry(t, jsonHandler(`{"status":"degraded"}`), jsonHandler(`{"version":"dev"}`))
		status, out := runFormat(t, target, healthTags, conformance.FormatMarkdown)
		require.Equalf(t, 1, status, "report:\n%s", out)
		assert.Contains(t, out, "2 scenarios: 1 passed, 1 failed, 0 skipped")
		assert.Contains(t, out, "## Scenarios that did not pass\n\n| Suite | Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|---|\n"+
			"| core | server-health | the server reports it is healthy | FAIL | the registry answers 200 with: | GET /health returned status \"degraded\", want \"ok\" |\n")
		assert.Contains(t, out, "| server-health | the server reports its version | PASS | - | - |\n")
		assert.Contains(t, out, "## core: 1/2 passed, 1 failed\n\n")
	})

	t.Run("a skip is a skip, not a pass", func(t *testing.T) {
		stub := &stubRegistrar{create: answer{http.StatusForbidden, `{"error":"self_managed_disabled","message":"managed agents only"}`}}
		status, out := runFormat(t, stub.target(t), registerTags, conformance.FormatMarkdown)
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "3 scenarios: 1 passed, 0 failed, 2 skipped")
		assert.Contains(t, out, "| core | agent-register | a registered agent is provisioning | SKIPPED | - | - |\n")
		assert.Contains(t, out, "## core: 1/3 passed, 2 skipped\n\n")
	})
}
