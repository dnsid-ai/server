package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestAgentChallengePasses(t *testing.T) {
	got := runScenario(t, newFakeRegistry(t, nil), "agent-challenge")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("agent-challenge is not tagged required")
	}
	want := []string{"register", "fetch-challenge", "nonce-withheld", "wrong-signature", "answer", "status-ready", "replay", "unknown-agent"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestAgentChallengeFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"no challenge issued":       {&fakeRegistry{omitChallenge: true}, "fetch-challenge"},
		"answer without nonce ok":   {&fakeRegistry{acceptNoNonce: true}, "nonce-withheld"},
		"any signature accepted":    {&fakeRegistry{acceptAny: true}, "wrong-signature"},
		"never becomes ready":       {&fakeRegistry{stayProvision: true}, "status-ready"},
		"wrong state after answer":  {&fakeRegistry{challengeState: "VERIFYING"}, "status-ready"},
		"replay accepted":           {&fakeRegistry{acceptReplay: true}, "replay"},
		"unknown agent is accepted": {&fakeRegistry{unknownIs: http.StatusAccepted}, "unknown-agent"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runScenario(t, newFakeRegistry(t, tc.fake), "agent-challenge")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}
