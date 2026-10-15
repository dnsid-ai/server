package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestSuStatusPasses(t *testing.T) {
	for _, tc := range []struct{ state, reason string }{
		{"PROVISIONING", ""}, {"ACTIVE", ""}, {"REVOKED", "policyViolation"}, {"RETIRED", ""},
	} {
		t.Run(tc.state, func(t *testing.T) {
			f := &fakeRegistry{}
			target := specTarget(t, f, "")
			target.AgentFQDN = f.addAgent(t, "handed", tc.state, tc.reason).domain
			got := runSuite(t, target, conformance.SuiteSpec, "su-status")
			if got.Status != conformance.Pass {
				t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
			}
			if !got.Required() || got.SpecRef != "7.3" {
				t.Fatalf("su-status is not required with SpecRef 7.3: %+v", got)
			}
			want := []string{"resolve-record", "fetch-status", "valid-status"}
			if len(got.Steps) != len(want) {
				t.Fatalf("steps = %+v, want %v", got.Steps, want)
			}
		})
	}
}

func TestSuStatusFails(t *testing.T) {
	cases := map[string]struct {
		fake  *fakeRegistry
		state string
		step  string
	}{
		"no record published":     {&fakeRegistry{unpublished: true}, "ACTIVE", "resolve-record"},
		"two records":             {&fakeRegistry{twoRecords: true}, "ACTIVE", "resolve-record"},
		"su lacks a scheme":       {&fakeRegistry{recordDropTag: "su"}, "ACTIVE", "resolve-record"},
		"status is 404":           {&fakeRegistry{suStatus: http.StatusNotFound}, "ACTIVE", "fetch-status"},
		"status is 500":           {&fakeRegistry{suStatus: http.StatusInternalServerError}, "ACTIVE", "fetch-status"},
		"status is html":          {&fakeRegistry{suContentType: "text/html"}, "ACTIVE", "fetch-status"},
		"status not on su's host": {&fakeRegistry{suWrongHost: true}, "ACTIVE", "fetch-status"},
		"body is not json":        {&fakeRegistry{suBody: "<html>"}, "ACTIVE", "valid-status"},
		"unknown state":           {&fakeRegistry{suState: "READY"}, "ACTIVE", "valid-status"},
		"no state":                {&fakeRegistry{suBody: `{"lastTransitionAt":"2026-10-15T09:00:00Z"}`}, "ACTIVE", "valid-status"},
		"no lastTransitionAt":     {&fakeRegistry{suOmitTime: true}, "ACTIVE", "valid-status"},
		"lastTransitionAt ahead":  {&fakeRegistry{suFuture: true}, "ACTIVE", "valid-status"},
		"revoked without reason":  {&fakeRegistry{suOmitReason: true}, "REVOKED", "valid-status"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			target := specTarget(t, tc.fake, "")
			target.AgentFQDN = tc.fake.addAgent(t, "handed", tc.state, "keyCompromise").domain
			got := runSuite(t, target, conformance.SuiteSpec, "su-status")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}

func TestSuStatusPreconditions(t *testing.T) {
	t.Run("no agent name", func(t *testing.T) {
		got := runSuite(t, specTarget(t, &fakeRegistry{}, ""), conformance.SuiteSpec, "su-status")
		if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeMissingAgentFQDN {
			t.Fatalf("status = %s %s, want PRECONDITION %s: %+v", got.Status, got.PreconditionCode, conformance.CodeMissingAgentFQDN, got.Steps)
		}
	})
	t.Run("resolver down", func(t *testing.T) {
		f := &fakeRegistry{}
		target := newFakeRegistry(t, f)
		target.AgentFQDN = f.addAgent(t, "handed", "ACTIVE", "").domain
		target.Resolver = "127.0.0.1:1"
		got := runSuite(t, target, conformance.SuiteSpec, "su-status")
		if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeTargetUnreachable {
			t.Fatalf("status = %s %s, want PRECONDITION %s: %+v", got.Status, got.PreconditionCode, conformance.CodeTargetUnreachable, got.Steps)
		}
	})
}
