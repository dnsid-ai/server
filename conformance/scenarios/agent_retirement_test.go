package scenarios_test

import (
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestAgentRetirementPasses(t *testing.T) {
	got := runOnly(t, newFakeRegistry(t, nil), "agent-retirement")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("agent-retirement is not tagged required")
	}
	want := []string{"register", "answer-challenge", "log-issuance", "retire", "status-retired", "retire-again", "revoke-refused", "cancel-refused", "jwks-still-served", "events-retirement", "log-retirement-entry", "retire-unverified-refused", "retire-revoked-refused", "unknown-agent"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestAgentRetirementFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"retire answers another status":  {&fakeRegistry{retireStatus: "RETIRING"}, "retire"},
		"state unchanged":                {&fakeRegistry{retireNoop: true}, "status-retired"},
		"second retirement refused":      {&fakeRegistry{retireOnce: true}, "retire-again"},
		"second retirement moves time":   {&fakeRegistry{retireMoves: true}, "retire-again"},
		"retired agent revocable":        {&fakeRegistry{revokeRetired: true}, "revoke-refused"},
		"retired agent cancellable":      {&fakeRegistry{cancelRetired: true}, "cancel-refused"},
		"key withdrawn":                  {&fakeRegistry{retireTombstone: true}, "jwks-still-served"},
		"no retirement event":            {&fakeRegistry{noRetirement: true}, "events-retirement"},
		"no retirement entry":            {&fakeRegistry{noLogEnd: true}, "log-retirement-entry"},
		"retirement entry twice":         {&fakeRegistry{logEndTwice: true}, "log-retirement-entry"},
		"retirement entry bad signature": {&fakeRegistry{logBadSig: true}, "log-retirement-entry"},
		"retirement recorded twice":      {&fakeRegistry{retireTwice: true}, "events-retirement"},
		"unverified agent retirable":     {&fakeRegistry{retireAny: true}, "retire-unverified-refused"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runOnly(t, newFakeRegistry(t, tc.fake), "agent-retirement")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}
