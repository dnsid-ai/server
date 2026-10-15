package registry_test

import (
	"encoding/json"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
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

// TestEventTypesMatchSDK checks that every draft event type the registry
// names is spelt as dnsid-go's log package spells it. EventRegistration is
// the registry's own and has no SDK counterpart.
func TestEventTypesMatchSDK(t *testing.T) {
	pairs := map[registry.EventType]dnsidlog.LogEventType{
		registry.EventIssuance:    dnsidlog.LogEventIssuance,
		registry.EventKeyRotation: dnsidlog.LogEventKeyRotation,
		registry.EventRevocation:  dnsidlog.LogEventRevocation,
		registry.EventRetirement:  dnsidlog.LogEventRetirement,
		registry.EventMigration:   dnsidlog.LogEventMigration,
	}
	for ours, theirs := range pairs {
		if string(ours) != string(theirs) {
			t.Errorf("event type %q, dnsid-go %q", ours, theirs)
		}
	}
	for _, typ := range registry.EventTypes() {
		if _, draft := pairs[typ]; !draft && typ != registry.EventRegistration {
			t.Errorf("event type %q is neither a draft type nor the registry's own", typ)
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

// TestThumbprintMatchesSDK checks that the kid this registry publishes is
// the kid dnsid-go gives a key it generates, for both key types, so an
// SDK agent's keyid of domain#kid names the key the JWKS serves.
func TestThumbprintMatchesSDK(t *testing.T) {
	for name, provider := range map[string]*dnsid.LocalKeyProvider{
		"ed25519": dnsid.GenerateEd25519KeyProvider(),
		"es256":   dnsid.GenerateES256KeyProvider(),
	} {
		t.Run(name, func(t *testing.T) {
			key := provider.JWK()
			raw, err := json.Marshal(key)
			if err != nil {
				t.Fatal(err)
			}
			got, err := registry.Thumbprint(raw)
			if err != nil {
				t.Fatal(err)
			}
			kid, _ := key.KeyID()
			if got != kid {
				t.Fatalf("Thumbprint = %q, dnsid-go kid = %q", got, kid)
			}
			published, err := registry.PublishedKey(raw)
			if err != nil {
				t.Fatal(err)
			}
			alg, _ := key.Algorithm()
			if string(published["alg"]) != `"`+alg.String()+`"` {
				t.Fatalf("alg = %s, dnsid-go alg = %q", published["alg"], alg.String())
			}
		})
	}
}
