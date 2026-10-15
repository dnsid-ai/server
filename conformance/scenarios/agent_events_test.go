package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestAgentEventsPasses(t *testing.T) {
	got := runScenario(t, newFakeRegistry(t, nil), "agent-events")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("agent-events is not tagged required")
	}
	want := []string{"register", "events-after-register", "activate", "events-issuance", "page", "limit-below-one", "unknown-cursor", "unknown-agent"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestAgentEventsFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"nothing recorded":          {&fakeRegistry{noEvents: true}, "events-after-register"},
		"no issuance event":         {&fakeRegistry{noIssuance: true}, "events-issuance"},
		"oldest first":              {&fakeRegistry{oldestFirst: true}, "events-issuance"},
		"cursor on the last page":   {&fakeRegistry{alwaysCursor: true}, "events-issuance"},
		"cursor never advances":     {&fakeRegistry{stuckCursor: true}, "page"},
		"limit zero accepted":       {&fakeRegistry{acceptLimit0: true}, "limit-below-one"},
		"unknown cursor accepted":   {&fakeRegistry{acceptCursor: true}, "unknown-cursor"},
		"unknown agent has history": {&fakeRegistry{unknownIs: http.StatusOK}, "unknown-agent"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runScenario(t, newFakeRegistry(t, tc.fake), "agent-events")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}
