package registry_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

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

// TestRecordVerifiesWithSDK is the record as a relying party reads it, with
// the agent under one name and the entity under another. The TXT value is
// parsed and validated by dnsid-go, and lr is parsed by its c2sptlog
// reference. The ek document is accepted as a draft-01 record-signing key
// set, and sg is verified with the one key it serves over the canonical
// content dnsid-go computes.
func TestRecordVerifiesWithSDK(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &registry.Registry{
		Zone:      "agents.example.test",
		Entity:    "example.test",
		EntityKey: key,
		Hosting:   registry.Hosting{BaseURL: "https://registry.example"},
	}
	operational, err := json.Marshal(dnsid.GenerateEd25519KeyProvider().JWK())
	if err != nil {
		t.Fatal(err)
	}
	agent, _, err := r.Register(t.Context(), registry.Registration{Name: "alice", OperationalKey: operational})
	if err != nil {
		t.Fatal(err)
	}

	txt, err := r.RecordTXT(agent)
	if err != nil {
		t.Fatalf("RecordTXT: %v", err)
	}
	rec, err := dnsid.ParseTXTRecord(txt)
	if err != nil {
		t.Fatalf("dnsid-go does not parse the record %q: %v", txt, err)
	}
	if err := rec.Validate(agent.FQDN); err != nil {
		t.Fatalf("dnsid-go does not validate the record %q: %v", txt, err)
	}
	if rec.GovernanceID != "example.test" || rec.EntityKeyURI != "https://example.test/.well-known/dnsid-ek.json" || rec.KeyURI != "https://alice.agents.example.test/.well-known/jwks.json" || rec.StatusURI != "https://registry.example/status/alice.agents.example.test" {
		t.Fatalf("record = %+v", rec)
	}
	ref, err := c2sptlog.ParseReference(rec.LogRef)
	if err != nil {
		t.Fatalf("dnsid-go does not parse lr %q: %v", rec.LogRef, err)
	}
	if ref.Scope != "testnet" || ref.LogPrefix != "https://registry.example/log" || ref.StreamID != agent.LogStream {
		t.Fatalf("lr = %+v", ref)
	}

	jwk, err := r.EntityJWK()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(map[string]any{"keys": []any{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	set, err := dnsid.ParseJWKS(doc)
	if err != nil {
		t.Fatalf("dnsid-go does not parse the ek document %s: %v", doc, err)
	}
	signing, err := set.CurrentRecordSigningKey(dnsid.DefaultPublishProfile)
	if err != nil {
		t.Fatalf("dnsid-go does not accept the ek document as a record-signing key set: %v", err)
	}
	if signing.Alg() != dnsid.JoseAlgEdDSA {
		t.Fatalf("alg = %s", signing.Alg())
	}
	thumbprint, err := signing.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	if kid, err := r.EntityKeyID(); err != nil || kid != thumbprint || signing.Kid() != thumbprint {
		t.Fatalf("kid %q / %q, dnsid-go thumbprint %q, %v", kid, signing.Kid(), thumbprint, err)
	}
	var pub struct {
		X string `json:"x"`
	}
	raw, err := json.Marshal(signing.Raw())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &pub); err != nil {
		t.Fatal(err)
	}
	x, err := base64.RawURLEncoding.DecodeString(pub.X)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(rec.Signature)
	if err != nil {
		t.Fatalf("sg is not unpadded base64url: %v", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(x), rec.CanonicalContent(), sig) {
		t.Fatalf("sg does not verify over dnsid-go's canonical content %q with the served key", rec.CanonicalContent())
	}
}
