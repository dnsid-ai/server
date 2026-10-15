package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestKeyRotationPasses(t *testing.T) {
	got := runOnly(t, newFakeRegistry(t, nil), "key-rotation")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("key-rotation is not tagged required")
	}
	want := []string{"register", "answer-challenge", "log-issuance", "prepare-rotation", "sign-and-submit", "jwks-serves-new-key", "status-active", "events-key-rotation", "log-rotation-entry", "old-key-refused", "same-key-refused", "unverified-agent-refused", "unknown-agent"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestKeyRotationFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"prepare answers 202":               {&fakeRegistry{rotateStatus: http.StatusAccepted}, "prepare-rotation"},
		"rotation names the wrong previous": {&fakeRegistry{rotatePrevThumb: true}, "prepare-rotation"},
		"rotation carries another key":      {&fakeRegistry{rotateOtherKey: true}, "prepare-rotation"},
		"submission rejected":               {&fakeRegistry{submitState: "rejected"}, "log-issuance"},
		"jwks serves another key":           {&fakeRegistry{jwksOtherKey: true}, "jwks-serves-new-key"},
		"jwks serves two keys":              {&fakeRegistry{jwksKeys: 2}, "jwks-serves-new-key"},
		"no rotation event":                 {&fakeRegistry{noRotationEvent: true}, "events-key-rotation"},
		"rotation not in the log":           {&fakeRegistry{noLogRotation: true}, "log-rotation-entry"},
		"rotation off the chain":            {&fakeRegistry{logBadChain: true}, "log-rotation-entry"},
		"old key accepted as previous":      {&fakeRegistry{rotateAnyPrevious: true}, "old-key-refused"},
		"rotation to the same key":          {&fakeRegistry{rotateSameKey: true}, "same-key-refused"},
		"unverified agent accepted":         {&fakeRegistry{tlogAnyState: true}, "unverified-agent-refused"},
		"unknown agent accepted":            {&fakeRegistry{unknownIs: http.StatusOK}, "unknown-agent"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runOnly(t, newFakeRegistry(t, tc.fake), "key-rotation")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}
