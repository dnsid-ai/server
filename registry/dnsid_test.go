package registry_test

import (
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/registry"
)

// The registry's vocabulary is its own so the package builds without the
// SDK, but it must say exactly what the SDK's verifier accepts: the six
// states in the status document and the REVOCATION reason codes.

func TestStatesMatchSDK(t *testing.T) {
	ours, theirs := registry.States(), dnsidlog.AgentStates()
	if len(ours) != len(theirs) {
		t.Fatalf("registry has %d states, dnsid-go has %d", len(ours), len(theirs))
	}
	for i := range ours {
		if string(ours[i]) != string(theirs[i]) {
			t.Errorf("state %d: registry %q, dnsid-go %q", i, ours[i], theirs[i])
		}
	}
}

func TestRevocationReasonsMatchSDK(t *testing.T) {
	for _, r := range registry.RevocationReasons() {
		if !dnsidlog.ValidRevocationReason(string(r)) {
			t.Errorf("dnsid-go rejects reason %q", r)
		}
	}
}
