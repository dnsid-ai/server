package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

// runAuth runs the auth suite against target and returns the result of
// the scenario with the ID.
func runAuth(t *testing.T, target conformance.Target, id string) conformance.Result {
	t.Helper()
	return runSuite(t, target, conformance.SuiteAuth, id)
}

func TestAPIKeysPasses(t *testing.T) {
	got := runAuth(t, newFakeRegistry(t, nil), "api-keys")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("api-keys is not tagged required")
	}
	want := []string{"create-member-key", "list-keys", "member-reaches-agent-route", "member-forbidden-on-admin-route", "revoke-key", "revoked-key-refused", "revoke-unknown-key", "no-key-refused", "cleanup"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestAPIKeysFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"created with 200":            {&fakeRegistry{keyCreateStatus: http.StatusOK}, "create-member-key"},
		"key withheld":                {&fakeRegistry{omitKey: true}, "create-member-key"},
		"wrong role":                  {&fakeRegistry{keyRole: "admin"}, "create-member-key"},
		"listing leaks the key":       {&fakeRegistry{listShowsKey: true}, "list-keys"},
		"listing misses the key":      {&fakeRegistry{listEmpty: true}, "list-keys"},
		"member cannot reach agents":  {&fakeRegistry{memberIsNobody: true}, "member-reaches-agent-route"},
		"member is admin":             {&fakeRegistry{memberIsAdmin: true}, "member-forbidden-on-admin-route"},
		"revoke answers 200":          {&fakeRegistry{revokeStatus: http.StatusOK}, "revoke-key"},
		"revoked key still works":     {&fakeRegistry{keepRevoked: true}, "revoked-key-refused"},
		"second revoke is not 404":    {&fakeRegistry{revokeTwice: true}, "revoke-unknown-key"},
		"no credentials are accepted": {&fakeRegistry{noAuth: true}, "no-key-refused"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runAuth(t, newFakeRegistry(t, tc.fake), "api-keys")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}

// TestAPIKeysNeedsAKey checks the runner reports a precondition, not a
// failure, when it was given no admin key.
func TestAPIKeysNeedsAKey(t *testing.T) {
	target := newFakeRegistry(t, nil)
	target.APIKey = ""
	got := runAuth(t, target, "api-keys")
	if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeMissingAPIKey {
		t.Fatalf("status = %s (%s), want PRECONDITION %s: %+v", got.Status, got.PreconditionCode, conformance.CodeMissingAPIKey, got.Steps)
	}
}

// TestAPIKeysCleanupRevokes checks a key left behind by a failing step is
// revoked by the cleanup hook.
func TestAPIKeysCleanupRevokes(t *testing.T) {
	fake := &fakeRegistry{listEmpty: true}
	target := newFakeRegistry(t, fake)
	got := runAuth(t, target, "api-keys")
	if got.Status != conformance.Fail || failedStep(got) != "list-keys" {
		t.Fatalf("status = %s at %q, want FAIL at list-keys", got.Status, failedStep(got))
	}
	if last := got.Steps[len(got.Steps)-1]; last.Name != "cleanup" || last.Status != conformance.Pass {
		t.Fatalf("cleanup = %+v, want PASS", last)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for key, k := range fake.keys {
		if key != fake.adminKey && !k.revoked {
			t.Fatalf("key %s (%s) was left behind", k.id, k.role)
		}
	}
}
