package scenarios_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestAgentJWKSPasses(t *testing.T) {
	got := runScenario(t, newFakeRegistry(t, nil), "agent-jwks")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("agent-jwks is not tagged required")
	}
	want := []string{"register", "answer-challenge", "ku-url-reported", "fetch-jwks", "one-current-key", "key-matches-registered"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestAgentJWKSFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"challenge never accepted":  {&fakeRegistry{stayProvision: true}, "answer-challenge"},
		"no ku_url":                 {&fakeRegistry{omitKuURL: true}, "ku-url-reported"},
		"ku_url on another host":    {&fakeRegistry{kuURLHost: "registry.example"}, "ku-url-reported"},
		"jwks is 404":               {&fakeRegistry{jwksStatus: http.StatusNotFound}, "fetch-jwks"},
		"jwks is not json":          {&fakeRegistry{jwksBody: "<html>"}, "fetch-jwks"},
		"jwks has duplicate kids":   {&fakeRegistry{jwksBody: `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"a","alg":"EdDSA"},{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"a","alg":"EdDSA"}]}`}, "fetch-jwks"},
		"two current keys":          {&fakeRegistry{jwksKeys: 2}, "one-current-key"},
		"no keys":                   {&fakeRegistry{jwksBody: `{"keys":[]}`}, "one-current-key"},
		"kid missing":               {&fakeRegistry{jwksKid: "-"}, "one-current-key"},
		"kid is not the thumbprint": {&fakeRegistry{jwksKid: "k1"}, "one-current-key"},
		"alg missing":               {&fakeRegistry{jwksOmitAlg: true}, "one-current-key"},
		"another key served":        {&fakeRegistry{jwksOtherKey: true}, "key-matches-registered"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runScenario(t, newFakeRegistry(t, tc.fake), "agent-jwks")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}

// TestAgentJWKSIsFetchedOnTheAgentHost checks the request for the document
// is dialled to the target but carries the agent's name, and nothing else,
// as its Host, so a registry that routes by host can answer it.
func TestAgentJWKSIsFetchedOnTheAgentHost(t *testing.T) {
	fake := &fakeRegistry{}
	got := runScenario(t, newFakeRegistry(t, fake), "agent-jwks")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s: %+v", got.Status, got.Steps)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.jwksHosts) != 1 || !strings.HasSuffix(fake.jwksHosts[0], "."+fake.zone) || strings.Contains(fake.jwksHosts[0], ":") {
		t.Fatalf("the JWKS was fetched with Host %v, want the agent's name under %s once", fake.jwksHosts, fake.zone)
	}
}

func TestAgentJWKSUnreachable(t *testing.T) {
	got := runScenario(t, closedTarget(t), "agent-jwks")
	if got.Status != conformance.Precondition {
		t.Fatalf("status = %s, want PRECONDITION: %+v", got.Status, got.Steps)
	}
}
