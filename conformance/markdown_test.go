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
		assert.Contains(t, out, "# DNSid conformance report\n\n2 scenarios: 2 passed, 0 failed, 0 skipped\n\n<details><summary>core: 2/2 passed</summary>\n\n")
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
		assert.Contains(t, out, "<details><summary>core: 1/2 passed, 1 failed</summary>\n\n")
	})

	t.Run("a skip is a skip, not a pass", func(t *testing.T) {
		stub := &stubRegistrar{create: answer{http.StatusForbidden, `{"error":"self_managed_disabled","message":"managed agents only"}`}}
		status, out := runFormat(t, stub.target(t), registerTags, conformance.FormatMarkdown)
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "3 scenarios: 1 passed, 0 failed, 2 skipped")
		assert.Contains(t, out, "| core | agent-register | a registered agent is provisioning | SKIPPED | - | - |\n")
		assert.Contains(t, out, "<details><summary>core: 1/3 passed, 2 skipped</summary>\n\n")
	})
}
