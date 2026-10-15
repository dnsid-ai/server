package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestIdentityRecordPasses(t *testing.T) {
	got := runScenario(t, newFakeRegistry(t, nil), "identity-record")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("identity-record is not tagged required")
	}
	want := []string{"register", "ek-url-reported", "canonical-record", "sign-record", "wrong-signature-refused", "answer-challenge", "republish-record", "unknown-agent"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestIdentityRecordFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"no ek_url":                  {&fakeRegistry{omitEkURL: true}, "ek-url-reported"},
		"ek_url off the entity":      {&fakeRegistry{ekURLHost: "elsewhere.example"}, "ek-url-reported"},
		"ek document is 404":         {&fakeRegistry{ekStatus: http.StatusNotFound}, "ek-url-reported"},
		"ek key without kid":         {&fakeRegistry{ekOmitKid: true}, "ek-url-reported"},
		"record route is 500":        {&fakeRegistry{recordStatus: http.StatusInternalServerError}, "canonical-record"},
		"record targets another kid": {&fakeRegistry{recordKid: "k1"}, "canonical-record"},
		"record lacks lr":            {&fakeRegistry{recordDropTag: "lr"}, "canonical-record"},
		"record lacks ek":            {&fakeRegistry{recordDropTag: "ek"}, "canonical-record"},
		"ku off the agent's name":    {&fakeRegistry{recordKuHost: "registry.example"}, "canonical-record"},
		"content not canonical":      {&fakeRegistry{recordUnsorted: true}, "canonical-record"},
		"signature route is 500":     {&fakeRegistry{signStatus: http.StatusInternalServerError}, "sign-record"},
		"no records":                 {&fakeRegistry{signNoRecords: true}, "sign-record"},
		"record at the wrong name":   {&fakeRegistry{signWrongName: true}, "sign-record"},
		"signed with another key":    {&fakeRegistry{signOtherKey: true}, "sign-record"},
		"ek serves another key":      {&fakeRegistry{ekOtherKey: true}, "sign-record"},
		"signed content differs":     {&fakeRegistry{signOtherContent: true}, "sign-record"},
		"any signature accepted":     {&fakeRegistry{acceptAnySig: true}, "wrong-signature-refused"},
		"unknown agent has a record": {&fakeRegistry{recordUnknownIs: http.StatusOK}, "unknown-agent"},
		"unknown agent is 400":       {&fakeRegistry{recordUnknownIs: http.StatusBadRequest}, "unknown-agent"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runScenario(t, newFakeRegistry(t, tc.fake), "identity-record")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}

func TestIdentityRecordUnreachable(t *testing.T) {
	got := runScenario(t, closedTarget(t), "identity-record")
	if got.Status != conformance.Precondition {
		t.Fatalf("status = %s, want PRECONDITION: %+v", got.Status, got.Steps)
	}
}
