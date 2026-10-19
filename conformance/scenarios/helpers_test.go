package scenarios_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/scenarios"
)

// only returns a fresh catalogue holding just the scenario with the given
// ID, so a test of one scenario is not failed by the stubs the others
// would need.
func only(t *testing.T, id string) []*conformance.Scenario {
	t.Helper()
	for _, sc := range scenarios.All() {
		if sc.ID == id {
			return []*conformance.Scenario{sc}
		}
	}
	require.FailNowf(t, "scenario not in the catalogue", "%s", id)
	return nil
}
