package scenarios_test

import (
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestLogIssuanceEntryFails(t *testing.T) {
	cases := map[string]struct {
		fake  *fakeRegistry
		issue bool
		step  string
	}{
		"stream empty":               {&fakeRegistry{}, false, "stream-has-entries"},
		"first entry not issuance":   {&fakeRegistry{issueAs: "RETIREMENT"}, true, "issuance-entry"},
		"issuance for another agent": {&fakeRegistry{prepareForOther: "other.agents.example.test"}, true, "issuance-entry"},
		"issuance names another gi":  {&fakeRegistry{prepareGI: "other.test"}, true, "issuance-entry"},
		"ku serves another key":      {&fakeRegistry{jwksOtherKey: true}, true, "keys-match-record"},
		"ek serves another key":      {&fakeRegistry{ekOtherKey: true}, true, "keys-match-record"},
		"countersignature broken":    {&fakeRegistry{issueBadSig: true}, true, "signatures-verify"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			target := specTarget(t, tc.fake, "")
			handed := tc.fake.addAgent(t, "handed", "ACTIVE", "")
			if tc.issue {
				tc.fake.issue(t, handed)
			}
			target.AgentFQDN = handed.domain
			got := runSuite(t, target, conformance.SuiteSpec, "log-issuance-entry")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
	t.Run("no agent", func(t *testing.T) {
		got := runSuite(t, specTarget(t, &fakeRegistry{}, ""), conformance.SuiteSpec, "log-issuance-entry")
		if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeMissingAgentFQDN {
			t.Fatalf("status = %s %s, want PRECONDITION %s", got.Status, got.PreconditionCode, conformance.CodeMissingAgentFQDN)
		}
	})
}
