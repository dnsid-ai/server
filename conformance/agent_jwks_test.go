package conformance_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const jwksTags = "@host-unknown"

// TestAgentJWKSUnknownHostPasses checks the passing shape and that the
// runner asked the host it meant: a name under the zone of the agent it
// registered, sent as the Host header to the base URL.
func TestAgentJWKSUnknownHostPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), jwksTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
	assert.Equal(t, "no-such-agent."+stubZone, stub.gotHost)
}

// TestAgentJWKSUnknownHostFails gives the registry one wrong answer at a
// time and checks the run fails with a detail naming the fault.
func TestAgentJWKSUnknownHostFails(t *testing.T) {
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"host found":     {stubRegistrar{unknownHost: answer{http.StatusOK, `{"keys":[]}`}}, "HTTP 200, want 404"},
		"text not found": {stubRegistrar{unknownHost: answer{http.StatusNotFound, "404 page not found\n"}}, "not the expected JSON"},
		"other code":     {stubRegistrar{unknownHost: answer{http.StatusNotFound, `{"error":"gone","message":"no"}`}}, `code "gone"`},
		"no code":        {stubRegistrar{unknownHost: answer{http.StatusNotFound, `{"message":"no"}`}}, "no error code"},
		"domain has no zone": {stubRegistrar{create: answer{http.StatusCreated,
			`{"id":"solo","domain":"solo","status":"VERIFICATION","status_url":"u"}`}}, `"solo" has no zone`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), jwksTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, "1 scenarios (1 failed)")
		})
	}
}

// TestAgentJWKSUnknownHostNamesTheHost checks that a failure names the
// request the way a reader can replay it: the path and the host.
func TestAgentJWKSUnknownHostNamesTheHost(t *testing.T) {
	stub := stubRegistrar{unknownHost: answer{http.StatusOK, `{"keys":[]}`}}
	_, out := runCore(t, stub.target(t), jwksTags)
	assert.Contains(t, out, fmt.Sprintf("GET https://no-such-agent.%s/.well-known/jwks.json returned HTTP 200, want 404", stubZone))
}
