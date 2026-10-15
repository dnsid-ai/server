package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestAgentRegisterPasses(t *testing.T) {
	got := runScenario(t, newFakeRegistry(t, nil), "agent-register")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("agent-register is not tagged required")
	}
	if got.Steps[0].Name != "register" {
		t.Fatalf("first step = %q, want register", got.Steps[0].Name)
	}
}

func TestAgentRegisterFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"created with 200":        {&fakeRegistry{createStatus: http.StatusOK}, "register"},
		"no id":                   {&fakeRegistry{omitID: true}, "register"},
		"wrong status":            {&fakeRegistry{createState: "PENDING"}, "register"},
		"requested name ignored":  {&fakeRegistry{ignoreName: true}, "register"},
		"create refused with 400": {&fakeRegistry{createStatus: http.StatusBadRequest}, "register"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runScenario(t, newFakeRegistry(t, tc.fake), "agent-register")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}

// TestAgentRegisterPrecondition checks the one code the runner maps to
// PRECONDITION: a registry that refuses the registration as self-managed
// is reported, not failed.
func TestAgentRegisterPrecondition(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"self_managed_disabled","message":"off"}`))
	})
	target := stubTarget(t, mux)
	got := runScenario(t, target, "agent-register")
	if got.Status != conformance.Precondition {
		t.Fatalf("status = %s, want PRECONDITION: %+v", got.Status, got.Steps)
	}
}

// TestAgentRegisterUnreachable checks a closed port is PRECONDITION with
// the unreachable code, as for every scenario.
func TestAgentRegisterUnreachable(t *testing.T) {
	got := runScenario(t, closedTarget(t), "agent-register")
	if got.Status != conformance.Precondition {
		t.Fatalf("status = %s, want PRECONDITION: %+v", got.Status, got.Steps)
	}
}
