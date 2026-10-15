package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

func TestTLogIssuancePasses(t *testing.T) {
	got := runSuite(t, newFakeRegistry(t, nil), conformance.SuiteTLogWrite, "tlog-issuance")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if !got.Required() {
		t.Fatal("tlog-issuance is not tagged required")
	}
	want := []string{"register", "answer-challenge", "prepare-issuance", "countersign", "tampered-entry-refused", "submit-entry", "entry-in-log", "resubmit-same-bytes", "second-issuance-refused", "unverified-agent-refused", "unknown-agent"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestTLogIssuanceFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"prepare answers 202":            {&fakeRegistry{prepareStatus: http.StatusAccepted}, "prepare-issuance"},
		"lr header names another stream": {&fakeRegistry{prepareOtherLR: true}, "prepare-issuance"},
		"issuance for another agent":     {&fakeRegistry{prepareForOther: "other.agents.example.test"}, "prepare-issuance"},
		"issuance names another gi":      {&fakeRegistry{prepareGI: "other.test"}, "prepare-issuance"},
		"issuance embeds another key":    {&fakeRegistry{prepareOtherKu: true}, "prepare-issuance"},
		"no entity signature":            {&fakeRegistry{prepareNoEntitySig: true}, "prepare-issuance"},
		"op signature already there":     {&fakeRegistry{prepareWithOpSig: true}, "prepare-issuance"},
		"submission rejected":            {&fakeRegistry{submitState: "rejected"}, "submit-entry"},
		"wrong entry hash":               {&fakeRegistry{submitWrongHash: true}, "submit-entry"},
		"no index":                       {&fakeRegistry{submitOmitIndex: true}, "submit-entry"},
		"lr names another index":         {&fakeRegistry{submitWrongLR: true}, "submit-entry"},
		"key_id names another key":       {&fakeRegistry{submitWrongKeyID: true}, "submit-entry"},
		"entry not in the log":           {&fakeRegistry{logDropsEntry: true}, "entry-in-log"},
		"other bytes in the log":         {&fakeRegistry{logOtherBytes: true}, "entry-in-log"},
		"resubmission refused":           {&fakeRegistry{resubmitRefused: true}, "resubmit-same-bytes"},
		"resubmission appends again":     {&fakeRegistry{resubmitNewIndex: true}, "resubmit-same-bytes"},
		"second issuance prepared":       {&fakeRegistry{issueTwice: true}, "second-issuance-refused"},
		"tampered entry accepted":        {&fakeRegistry{acceptTampered: true}, "tampered-entry-refused"},
		"unverified agent accepted":      {&fakeRegistry{tlogAnyState: true}, "unverified-agent-refused"},
		"unknown agent accepted":         {&fakeRegistry{unknownIs: http.StatusOK}, "unknown-agent"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runSuite(t, newFakeRegistry(t, tc.fake), conformance.SuiteTLogWrite, "tlog-issuance")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}

func TestTLogIssuancePreconditions(t *testing.T) {
	got := runSuite(t, conformance.Target{}, conformance.SuiteTLogWrite, "tlog-issuance")
	if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeMissingBaseURL {
		t.Fatalf("status = %s %s, want PRECONDITION %s", got.Status, got.PreconditionCode, conformance.CodeMissingBaseURL)
	}
	got = runSuite(t, closedTarget(t), conformance.SuiteTLogWrite, "tlog-issuance")
	if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeTargetUnreachable {
		t.Fatalf("status = %s %s, want PRECONDITION %s", got.Status, got.PreconditionCode, conformance.CodeTargetUnreachable)
	}
}
