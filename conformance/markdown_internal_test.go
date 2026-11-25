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

package conformance

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRenderMarkdown(t *testing.T) {
	pass := func(suite, feature, title string) row {
		return row{suite: suite, feature: feature, title: title, status: "PASS"}
	}

	t.Run("a passing run has no table of failures and a heading per suite", func(t *testing.T) {
		all := []row{pass("core", "server-health", "healthy"), pass("core", "server-health", "version"), pass("spec", "record", "served")}
		assert.Equal(t, "# DNSid conformance report\n\n"+
			"3 scenarios: 3 passed, 0 failed, 0 skipped\n\n"+
			"## core: 2/2 passed\n\n"+
			"| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n"+
			"| server-health | healthy | PASS | - | - |\n"+
			"| server-health | version | PASS | - | - |\n"+
			"\n"+
			"## spec: 1/1 passed\n\n"+
			"| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n"+
			"| record | served | PASS | - | - |\n"+
			"\n",
			renderMarkdown(all, map[string]int{"PASS": 3}))
	})

	t.Run("a failure is listed first and again under its suite", func(t *testing.T) {
		all := []row{
			pass("core", "server-health", "healthy"),
			{suite: "spec", feature: "record", title: "served", status: "FAIL", step: "the record is served", detail: "no TXT | at all"},
			{suite: "spec", feature: "record", title: "signed", status: "SKIPPED"},
			{suite: "spec", feature: "record", title: "later", status: "NOT RUN"},
		}
		assert.Equal(t, "# DNSid conformance report\n\n"+
			"4 scenarios: 1 passed, 1 failed, 1 skipped, 1 not run\n\n"+
			"## Scenarios that did not pass\n\n"+
			"| Suite | Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|---|\n"+
			"| spec | record | served | FAIL | the record is served | no TXT \\| at all |\n"+
			"| spec | record | signed | SKIPPED | - | - |\n"+
			"| spec | record | later | NOT RUN | - | - |\n\n"+
			"## core: 1/1 passed\n\n"+
			"| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n"+
			"| server-health | healthy | PASS | - | - |\n"+
			"\n"+
			"## spec: 0/3 passed, 1 failed, 1 skipped, 1 not run\n\n"+
			"| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n"+
			"| record | served | FAIL | the record is served | no TXT \\| at all |\n"+
			"| record | signed | SKIPPED | - | - |\n"+
			"| record | later | NOT RUN | - | - |\n"+
			"\n",
			renderMarkdown(all, map[string]int{"PASS": 1, "FAIL": 1, "SKIPPED": 1, "NOT RUN": 1}))
		assert.NotContains(t, renderMarkdown(all, nil), "<details")
	})

	t.Run("a run with no scenarios is the tally alone", func(t *testing.T) {
		assert.Equal(t, "# DNSid conformance report\n\n0 scenarios: 0 passed, 0 failed, 0 skipped\n\n", renderMarkdown(nil, map[string]int{}))
	})
}
