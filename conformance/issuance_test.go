package conformance_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

// runTLogWrite is runCore for the tlog-write suite.
func runTLogWrite(t *testing.T, target conformance.Target, tags string) (int, string) {
	t.Helper()
	return runSuite(t, target, conformance.SuiteTLogWrite, tags, "pretty")
}

// issuanceTags selects every tlog-write scenario.
const issuanceTags = "@tlog-issuance-prepare,@tlog-issuance-prepare-replay"

// TestIssuancePasses checks the passing shape of the two tlog-write
// scenarios and that the runner played the agent: it sent the
// registered key's kid as the Idempotency-Key, and the stub prepared an
// entry for that key.
func TestIssuancePasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runTLogWrite(t, stub.target(t), issuanceTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "2 scenarios (2 passed)")

	require.NotNil(t, stub.issuance, "the last scenario prepared an entry")
	client, err := c2sptlog.New(logRef)
	require.NoError(t, err)
	prepared, err := client.ParsePreparedEvent(stub.issuance.prepared)
	require.NoError(t, err)
	event, err := prepared.Event()
	require.NoError(t, err)
	assert.Equal(t, stubFQDN, event.Domain)
	registered, err := stub.servedKey()
	require.NoError(t, err)
	kid, _ := registered.KeyID()
	assert.Equal(t, kid, stub.issuance.key, "the Idempotency-Key is the registered key's kid")
}

// TestIssuanceFails gives the registry one wrong answer at a time and
// checks the run fails with a detail naming the fault, while the
// scenarios that do not read that answer still pass.
func TestIssuanceFails(t *testing.T) {
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
		passed int
	}{
		"prepare not implemented": {stubRegistrar{prepare: answer{http.StatusNotImplemented, `{"error":"not_implemented","message":"no"}`}}, "returned HTTP 501 not_implemented: no, want 201", 0},
		"prepare answers 200":     {stubRegistrar{prepare: answer{http.StatusOK, `{}`}}, "returned HTTP 200 with no error code in the body, want 201", 0},
		"prepare not an entry":    {stubRegistrar{prepare: answer{http.StatusCreated, `{"kind":"other"}`}}, "returned a body dnsid-go does not accept as a prepared entry", 0},
		"prepare not json":        {stubRegistrar{prepare: answer{http.StatusCreated, `entry`}}, "returned a body dnsid-go does not accept as a prepared entry", 0},
		"no log reference":        {stubRegistrar{noLogRef: true}, "returned no DNSID-Log-Reference header", 0},
		"log reference not as published": {stubRegistrar{otherLogRef: true},
			`returned DNSID-Log-Reference "c2sp-tlog:public:https://other.test/log#` + stubStream + `", want the published publication_config.log_ref "` + logRef + `"`, 0},
		"entry for another agent": {stubRegistrar{prepareFor: "other." + stubZone}, `returned an entry for "other.` + stubZone + `", want the agent "` + stubFQDN + `"`, 0},
		"replay answers 201":      {stubRegistrar{replayStatus: http.StatusCreated}, "returned HTTP 201 with no error code in the body, want 200", 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runTLogWrite(t, tc.stub.target(t), issuanceTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, tally(2, tc.passed))
		})
	}
}
