package conformance

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRenderMarkdown(t *testing.T) {
	pass := func(suite, feature, title string) row {
		return row{suite: suite, feature: feature, title: title, status: "PASS"}
	}

	t.Run("a passing run has no table of failures and folds every suite", func(t *testing.T) {
		all := []row{pass("core", "server-health", "healthy"), pass("core", "server-health", "version"), pass("spec", "record", "served")}
		assert.Equal(t, "# DNSid conformance report\n\n"+
			"3 scenarios: 3 passed, 0 failed, 0 skipped\n\n"+
			"<details><summary>core: 2/2 passed</summary>\n\n"+
			"| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n"+
			"| server-health | healthy | PASS | - | - |\n"+
			"| server-health | version | PASS | - | - |\n"+
			"\n</details>\n\n"+
			"<details><summary>spec: 1/1 passed</summary>\n\n"+
			"| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n"+
			"| record | served | PASS | - | - |\n"+
			"\n</details>\n\n",
			renderMarkdown(all, map[string]int{"PASS": 3}))
	})

	t.Run("a failure is listed first and its suite's block stays folded", func(t *testing.T) {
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
			"<details><summary>core: 1/1 passed</summary>\n\n"+
			"| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n"+
			"| server-health | healthy | PASS | - | - |\n"+
			"\n</details>\n\n"+
			"<details><summary>spec: 0/3 passed, 1 failed, 1 skipped, 1 not run</summary>\n\n"+
			"| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n"+
			"| record | served | FAIL | the record is served | no TXT \\| at all |\n"+
			"| record | signed | SKIPPED | - | - |\n"+
			"| record | later | NOT RUN | - | - |\n"+
			"\n</details>\n\n",
			renderMarkdown(all, map[string]int{"PASS": 1, "FAIL": 1, "SKIPPED": 1, "NOT RUN": 1}))
		assert.NotContains(t, renderMarkdown(all, nil), "<details open>")
	})

	t.Run("a run with no scenarios is the tally alone", func(t *testing.T) {
		assert.Equal(t, "# DNSid conformance report\n\n0 scenarios: 0 passed, 0 failed, 0 skipped\n\n", renderMarkdown(nil, map[string]int{}))
	})
}
