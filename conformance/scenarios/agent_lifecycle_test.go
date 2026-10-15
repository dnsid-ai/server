package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestAgentLifecyclePasses(t *testing.T) {
	got := runScenario(t, newFakeRegistry(t, nil), "agent-lifecycle")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("agent-lifecycle is not tagged required")
	}
	want := []string{"register", "answer-challenge", "log-issuance", "oidc-token", "revoke", "wait-revoked", "oidc-token-refused", "jwks-tombstone", "revoke-again", "events-revocation", "log-revocation-entry", "cancel", "cancelled-challenge-refused", "cancel-active-refused", "unknown-reason-refused", "revoke-key-compromise", "unknown-agent"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestAgentLifecycleFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"token refused for an active agent": {&fakeRegistry{tokenRefuseAll: true}, "oidc-token"},
		"token not for the agent":           {&fakeRegistry{tokenSub: "someone-else"}, "oidc-token"},
		"token minted for a revoked agent":  {&fakeRegistry{tokenForRevoked: true}, "oidc-token-refused"},
		"refusal names no state":            {&fakeRegistry{tokenStateless: true}, "oidc-token-refused"},
		"revoke answers another status":     {&fakeRegistry{agentRevokeStatus: "CANCELLED"}, "revoke"},
		"state not revoked":                 {&fakeRegistry{revokeState: "ACTIVE"}, "wait-revoked"},
		"reason missing":                    {&fakeRegistry{omitReason: true}, "wait-revoked"},
		"reason wrong":                      {&fakeRegistry{wrongReason: "keyCompromise"}, "wait-revoked"},
		"key still served":                  {&fakeRegistry{noTombstone: true}, "jwks-tombstone"},
		"tombstone is 404":                  {&fakeRegistry{tombstoneCode: http.StatusNotFound}, "jwks-tombstone"},
		"tombstone names no status":         {&fakeRegistry{tombstoneBody: `{"keys":[]}`}, "jwks-tombstone"},
		"tombstone keeps a key":             {&fakeRegistry{tombstoneBody: `{"status":"revoked","keys":[{}]}`}, "jwks-tombstone"},
		"revoke twice accepted":             {&fakeRegistry{agentRevokeTwice: true}, "revoke-again"},
		"no revocation event":               {&fakeRegistry{noRevocation: true}, "events-revocation"},
		"cancel answers another status":     {&fakeRegistry{cancelStatus: "CANCELLED"}, "cancel"},
		"cancelled challenge accepted":      {&fakeRegistry{cancelKeeps: true}, "cancelled-challenge-refused"},
		"active agent cancellable":          {&fakeRegistry{cancelAny: true}, "cancel-active-refused"},
		"any reason accepted":               {&fakeRegistry{anyReason: true}, "unknown-reason-refused"},
		"unknown agent revocable":           {&fakeRegistry{unknownIs: http.StatusOK}, "unknown-agent"},
		"no revocation entry":               {&fakeRegistry{noLogEnd: true}, "log-revocation-entry"},
		"revocation entry wrong reason":     {&fakeRegistry{logWrongReason: true}, "log-revocation-entry"},
		"revocation entry unsigned":         {&fakeRegistry{logUnsigned: true}, "log-revocation-entry"},
		"revocation entry bad signature":    {&fakeRegistry{logBadSig: true}, "log-revocation-entry"},
		"revocation entry off the chain":    {&fakeRegistry{logBadChain: true}, "log-revocation-entry"},
		"issuance refused":                  {&fakeRegistry{tlogAnyState: true, prepareStatus: http.StatusAccepted}, "log-issuance"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runScenario(t, newFakeRegistry(t, tc.fake), "agent-lifecycle")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}
