package scenarios_test

import (
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestListAgentsPasses(t *testing.T) {
	got := runScenario(t, newFakeRegistry(t, nil), "list-agents")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("list-agents is not tagged required")
	}
	want := []string{"register-two", "list-finds-both", "page-size", "limit-below-one"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestListAgentsFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"an agent is missing": {&fakeRegistry{listHides: true}, "list-finds-both"},
		"pages repeat":        {&fakeRegistry{listRepeats: true}, "page-size"},
		"limit ignored":       {&fakeRegistry{listNoLimit: true}, "page-size"},
		"no cursor":           {&fakeRegistry{listNoCursor: true}, "page-size"},
		"limit zero accepted": {&fakeRegistry{acceptLimit0: true}, "limit-below-one"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runScenario(t, newFakeRegistry(t, tc.fake), "list-agents")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}
