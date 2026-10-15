package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/scenarios"
)

func TestOIDCTokenExchangePasses(t *testing.T) {
	got := runSuite(t, newFakeRegistry(t, nil), conformance.SuiteOIDC, "oidc-token-exchange")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("oidc-token-exchange is not tagged required")
	}
	want := []string{"discover", "activate", "token-exchange", "token-rejects-bad-signature", "token-rejects-other-issuer", "token-rejects-replay", "token-rejects-unverified", "token-rejects-revoked", "token-rejects-retired"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

// TestOIDCTokenExchangeFails runs the scenario against fakes with one
// defect each, so every assertion is shown to catch what it is there for
// and to name the step that caught it.
func TestOIDCTokenExchangeFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"every assertion refused":         {&fakeRegistry{tokenRefuseAll: true}, "token-exchange"},
		"token from another issuer":       {&fakeRegistry{tokenIss: "https://other.example"}, "token-exchange"},
		"token for another subject":       {&fakeRegistry{tokenSub: "someone-else.example"}, "token-exchange"},
		"token for another audience":      {&fakeRegistry{tokenAud: "https://other.example"}, "token-exchange"},
		"token with two audiences":        {&fakeRegistry{tokenAud: []string{"https://relying-party.example", "https://other.example"}}, "token-exchange"},
		"token without jti":               {&fakeRegistry{tokenNoJTI: true}, "token-exchange"},
		"token already expired":           {&fakeRegistry{tokenExpired: true}, "token-exchange"},
		"token with alg none":             {&fakeRegistry{tokenAlg: "none"}, "token-exchange"},
		"token without kid":               {&fakeRegistry{tokenNoKid: true}, "token-exchange"},
		"token with an extra header":      {&fakeRegistry{tokenExtraHeader: true}, "token-exchange"},
		"token signed by another key":     {&fakeRegistry{tokenOtherKey: true}, "token-exchange"},
		"token type is not bearer":        {&fakeRegistry{tokenType: "MAC"}, "token-exchange"},
		"no access token":                 {&fakeRegistry{tokenNoAccess: true}, "token-exchange"},
		"another scope":                   {&fakeRegistry{tokenScope: "admin"}, "token-exchange"},
		"any signature accepted":          {&fakeRegistry{tokenAnySig: true}, "token-rejects-bad-signature"},
		"refusal with another code":       {&fakeRegistry{tokenRefusalCode: "invalid_client"}, "token-rejects-bad-signature"},
		"refusal with another status":     {&fakeRegistry{tokenRefusalHTTP: http.StatusUnauthorized}, "token-rejects-bad-signature"},
		"refusal without a description":   {&fakeRegistry{tokenNoReason: true}, "token-rejects-bad-signature"},
		"any audience accepted":           {&fakeRegistry{tokenAnyAudience: true}, "token-rejects-other-issuer"},
		"replay accepted":                 {&fakeRegistry{tokenReplay: true}, "token-rejects-replay"},
		"unverified agent gets a token":   {&fakeRegistry{tokenUnverified: true}, "token-rejects-unverified"},
		"revoked agent gets a token":      {&fakeRegistry{tokenForRevoked: true}, "token-rejects-revoked"},
		"refusal does not name the state": {&fakeRegistry{tokenStateless: true}, "token-rejects-revoked"},
		"retired agent gets a token":      {&fakeRegistry{tokenForRetired: true}, "token-rejects-retired"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runSuite(t, newFakeRegistry(t, tc.fake), conformance.SuiteOIDC, "oidc-token-exchange")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}

// TestOIDCTokenExchangeAbsentIsPrecondition: a registry with no discovery
// document does not offer OIDC, which is reported rather than failed.
func TestOIDCTokenExchangeAbsentIsPrecondition(t *testing.T) {
	got := runSuite(t, newFakeRegistry(t, &fakeRegistry{noOIDC: true}), conformance.SuiteOIDC, "oidc-token-exchange")
	if got.Status != conformance.Precondition || got.PreconditionCode != scenarios.CodeOIDCNotSupported {
		t.Fatalf("status = %s code = %q, want PRECONDITION %s: %+v", got.Status, got.PreconditionCode, scenarios.CodeOIDCNotSupported, got.Steps)
	}
}

// TestOIDCTokenExchangeNeedsAKey: the agents the scenario registers need
// the API key like every other scenario, while the token endpoint itself
// takes none; the fake refuses a key-less registration, so the scenario
// reports what the registry said.
func TestOIDCTokenExchangeNeedsAKey(t *testing.T) {
	target := newFakeRegistry(t, nil)
	target.APIKey = ""
	got := runSuite(t, target, conformance.SuiteOIDC, "oidc-token-exchange")
	if got.Status != conformance.Fail || failedStep(got) != "activate" {
		t.Fatalf("status = %s at %q, want FAIL at activate: %+v", got.Status, failedStep(got), got.Steps)
	}
}
