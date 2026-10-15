package scenarios_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/scenarios"
)

// TestSpecSuitePasses runs every spec scenario against the fake registry
// behind the stub nameserver with an agent handed over, in one run, as
// the runner does.
func TestSpecSuitePasses(t *testing.T) {
	f := &fakeRegistry{}
	target := specTarget(t, f, "")
	handed := f.addAgent(t, "handed", "ACTIVE", "")
	f.issue(t, handed)
	target.AgentFQDN = handed.domain
	r, err := conformance.Run(t.Context(), conformance.Options{
		Target:    target,
		Suites:    []conformance.Suite{conformance.SuiteSpec},
		Scenarios: only(scenarios.All(), "record-published", "ku-operational-key", "ek-entity-key", "su-status", "log-issuance-entry"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string][]string{
		"record-published":   {"resolve-record", "required-tags", "signature-present"},
		"ku-operational-key": {"resolve-record", "fetch-jwks", "one-current-key"},
		"ek-entity-key":      {"resolve-record", "fetch-jwks", "signature-verifies", "keys-distinct"},
		"su-status":          {"resolve-record", "fetch-status", "valid-status"},
		"log-issuance-entry": {"resolve-record", "stream-has-entries", "issuance-entry", "keys-match-record", "signatures-verify"},
	}
	for _, sc := range r.Suites[0].Scenarios {
		want, ok := ids[sc.ID]
		if !ok {
			t.Fatalf("unexpected scenario %s", sc.ID)
		}
		delete(ids, sc.ID)
		if sc.Status != conformance.Pass || !sc.Required() || sc.SpecRef == "" {
			t.Fatalf("%s: status = %s required %v spec %q: %+v", sc.ID, sc.Status, sc.Required(), sc.SpecRef, sc.Steps)
		}
		if len(sc.Steps) != len(want) {
			t.Fatalf("%s: steps = %+v, want %v", sc.ID, sc.Steps, want)
		}
		for i, name := range want {
			if sc.Steps[i].Name != name {
				t.Fatalf("%s: step %d = %q, want %q", sc.ID, i, sc.Steps[i].Name, name)
			}
		}
	}
	if len(ids) != 0 {
		t.Fatalf("scenarios missing from the run: %v", ids)
	}
}

func TestSpecScenariosFail(t *testing.T) {
	cases := map[string]struct {
		fake     *fakeRegistry
		scenario string
		step     string
	}{
		"no record":                    {&fakeRegistry{unpublished: true}, "record-published", "resolve-record"},
		"two records":                  {&fakeRegistry{twoRecords: true}, "record-published", "resolve-record"},
		"record lacks lr":              {&fakeRegistry{recordDropTag: "lr"}, "record-published", "resolve-record"},
		"ku off the agent's name":      {&fakeRegistry{recordKuHost: "registry.example"}, "record-published", "required-tags"},
		"ek off gi":                    {&fakeRegistry{ekURLHost: "elsewhere.example"}, "record-published", "required-tags"},
		"ku is 404":                    {&fakeRegistry{jwksStatus: http.StatusNotFound}, "ku-operational-key", "fetch-jwks"},
		"ku is not json":               {&fakeRegistry{jwksBody: "<html>"}, "ku-operational-key", "fetch-jwks"},
		"ku serves two keys":           {&fakeRegistry{jwksKeys: 2}, "ku-operational-key", "one-current-key"},
		"ku kid is not the thumbprint": {&fakeRegistry{jwksKid: "k1"}, "ku-operational-key", "one-current-key"},
		"ek is 404":                    {&fakeRegistry{ekStatus: http.StatusNotFound}, "ek-entity-key", "fetch-jwks"},
		"ek key without kid":           {&fakeRegistry{ekOmitKid: true}, "ek-entity-key", "fetch-jwks"},
		"ek serves another key":        {&fakeRegistry{ekOtherKey: true}, "ek-entity-key", "signature-verifies"},
		"record signed by another key": {&fakeRegistry{signOtherKey: true}, "ek-entity-key", "signature-verifies"},
		"ek and ku are one key":        {&fakeRegistry{ekIsKu: true}, "ek-entity-key", "keys-distinct"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			target := specTarget(t, tc.fake, "")
			target.AgentFQDN = tc.fake.addAgent(t, "handed", "ACTIVE", "").domain
			got := runSuite(t, target, conformance.SuiteSpec, tc.scenario)
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}

// TestLogScenariosReadTheRecord checks the log scenarios take the log
// prefix from the record's lr when the runner has an agent and no
// --log-url, and that --log-url still overrides it.
func TestLogScenariosReadTheRecord(t *testing.T) {
	// The fake's lr names a log nothing serves, so the checkpoint fetch
	// must go there and fail as unreachable, not to <base URL>/log, which
	// the fake serves and which would pass.
	nowhere := "https://" + strings.TrimPrefix(closedTarget(t).BaseURL, "http://") + "/log"
	f := &fakeRegistry{logRefPrefix: nowhere}
	target := specTarget(t, f, "")
	target.AgentFQDN = f.addAgent(t, "handed", "ACTIVE", "").domain
	got := runSuite(t, target, conformance.SuiteSpec, "log-checkpoint")
	if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeTargetUnreachable {
		t.Fatalf("with the record naming an unreachable log: status = %s %s, want PRECONDITION %s: %+v", got.Status, got.PreconditionCode, conformance.CodeTargetUnreachable, got.Steps)
	}
	target.LogURL = target.BaseURL + "/log"
	got = runSuite(t, target, conformance.SuiteSpec, "log-checkpoint")
	if got.Status != conformance.Pass {
		t.Fatalf("with --log-url naming the fake's log: status = %s, want PASS: %+v", got.Status, got.Steps)
	}
}

// TestProvisionAgent checks the hand-over: the agent it returns is
// ACTIVE at the registry and has a record.
func TestProvisionAgent(t *testing.T) {
	f := &fakeRegistry{}
	target := specTarget(t, f, "")
	fqdn, err := scenarios.ProvisionAgent(t.Context(), &target)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	a := f.agents[fqdn]
	f.mu.Unlock()
	if a == nil || a.state != "ACTIVE" || !a.issued {
		t.Fatalf("agent %q = %+v, want ACTIVE with its ISSUANCE logged", fqdn, a)
	}
	target.AgentFQDN = fqdn
	if got := runSuite(t, target, conformance.SuiteSpec, "record-published"); got.Status != conformance.Pass {
		t.Fatalf("record-published for the handed agent: %s: %+v", got.Status, got.Steps)
	}
	t.Run("no reference api", func(t *testing.T) {
		if _, err := scenarios.ProvisionAgent(t.Context(), &conformance.Target{BaseURL: ""}); err == nil {
			t.Fatal("ProvisionAgent without a base URL returned no error")
		}
	})
}
