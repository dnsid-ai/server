package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestAgentRejectPasses(t *testing.T) {
	got := runAuth(t, newFakeRegistry(t, nil), "agent-reject")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("agent-reject is not tagged required")
	}
	want := []string{"register", "reject", "status-revoked", "reject-again", "reject-active-refused", "reject-unknown"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestAgentRejectFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"reject answers 202":        {&fakeRegistry{rejectStatus: http.StatusAccepted}, "reject"},
		"reject reports REJECTED":   {&fakeRegistry{rejectAs: "REJECTED"}, "reject"},
		"status stays provisioning": {&fakeRegistry{rejectNoop: true}, "status-revoked"},
		"wrong reason":              {&fakeRegistry{rejectReason: "cessationOfOperation"}, "status-revoked"},
		"challenge survives":        {&fakeRegistry{rejectKeepsChallenge: true}, "status-revoked"},
		"second reject accepted":    {&fakeRegistry{rejectAny: true}, "reject-again"},
		"active agent rejected":     {&fakeRegistry{rejectActive: true}, "reject-active-refused"},
		"unknown agent is 409":      {&fakeRegistry{unknownIs: http.StatusConflict}, "reject-unknown"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runAuth(t, newFakeRegistry(t, tc.fake), "agent-reject")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}

func TestAgentRejectNeedsAKey(t *testing.T) {
	target := newFakeRegistry(t, nil)
	target.APIKey = ""
	got := runAuth(t, target, "agent-reject")
	if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeMissingAPIKey {
		t.Fatalf("status = %s (%s), want PRECONDITION %s", got.Status, got.PreconditionCode, conformance.CodeMissingAPIKey)
	}
}
