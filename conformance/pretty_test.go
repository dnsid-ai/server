package conformance_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

func TestPrettyReport(t *testing.T) {
	t.Run("every scenario passes", func(t *testing.T) {
		target := stubRegistry(t, jsonHandler(`{"status":"ok"}`), jsonHandler(`{"version":"dev"}`))
		status, out := runFormat(t, target, healthTags, conformance.FormatScenarios)
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Equal(t, "core\n  server-health\n    health   PASS\n    version  PASS\n\n2 passed, 0 failed, 0 skipped\n", out)
	})

	t.Run("a failure names the step and the fault", func(t *testing.T) {
		target := stubRegistry(t, jsonHandler(`{"status":"degraded"}`), jsonHandler(`{"version":"dev"}`))
		status, out := runFormat(t, target, healthTags, conformance.FormatScenarios)
		require.Equalf(t, 1, status, "report:\n%s", out)
		assert.Equal(t, "core\n  server-health\n"+
			"    health   FAIL  the registry answers 200 with: GET /health returned status \"degraded\", want \"ok\"\n"+
			"    version  PASS\n"+
			"\nscenarios that did not pass\n"+
			"  health   FAIL  the registry answers 200 with: GET /health returned status \"degraded\", want \"ok\"\n"+
			"\n1 passed, 1 failed, 0 skipped\n", out)
	})

	t.Run("a skip is a skip", func(t *testing.T) {
		stub := &stubRegistrar{create: answer{http.StatusForbidden, `{"error":"self_managed_disabled","message":"managed agents only"}`}}
		status, out := runFormat(t, stub.target(t), registerTags, conformance.FormatScenarios)
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "    register             SKIPPED\n    status-provisioning  SKIPPED\n    status-unknown       PASS\n")
		assert.Contains(t, out, "\n1 passed, 0 failed, 2 skipped\n")
	})

}
