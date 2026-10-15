package server

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/registry"
)

// TestStatusDocument reads the su document for an agent in PROVISIONING,
// ACTIVE and REVOKED: the specification state, the last transition and
// the reason code, in the shape dnsid-go's verifier validates, served
// without credentials and uncacheable; an unknown name is 404.
func TestStatusDocument(t *testing.T) {
	priv, key := testAgentKey(t)
	h, store := newTestServer(t, Deps{BaseURL: "http://localhost:8080", Authenticator: denyAll{}})
	r := &registry.Registry{Store: store, Zone: testZone}
	alice, _, err := r.Register(t.Context(), registry.Registration{Name: "alice", OperationalKey: mustJSON(t, key)})
	if err != nil {
		t.Fatal(err)
	}
	bob, challenge, err := r.Register(t.Context(), registry.Registration{Name: "bob", OperationalKey: mustJSON(t, key)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.AnswerChallenge(t.Context(), bob.FQDN, challenge.Nonce, signNonce(priv, challenge.Nonce)); err != nil {
		t.Fatal(err)
	}
	carol, _, err := r.Register(t.Context(), registry.Registration{Name: "carol", OperationalKey: mustJSON(t, key)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reject(t.Context(), carol.FQDN, "operator"); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		fqdn       string
		wantState  registry.State
		wantReason registry.RevocationReason
	}{
		{"provisioning", alice.FQDN, registry.StateProvisioning, ""},
		{"active", bob.FQDN, registry.StateActive, ""},
		{"revoked", carol.FQDN, registry.StateRevoked, registry.ReasonPolicyViolation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, h, http.MethodGet, "/status/"+tt.fqdn, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			if ct, cc := rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"); ct != "application/json" || cc != "no-store" {
				t.Fatalf("Content-Type %q Cache-Control %q", ct, cc)
			}
			var doc dnsid.AgentStatus
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if err := doc.Validate(); err != nil {
				t.Fatalf("dnsid-go rejects the document %s: %v", rec.Body.String(), err)
			}
			stored, err := store.Agent(t.Context(), tt.fqdn)
			if err != nil {
				t.Fatal(err)
			}
			if string(doc.State) != string(tt.wantState) || doc.RevocationReason != string(tt.wantReason) || !doc.LastTransitionAt.Equal(stored.LastTransitionAt) {
				t.Fatalf("document = %+v, want %s %q at %s", doc, tt.wantState, tt.wantReason, stored.LastTransitionAt)
			}
			if doc.LastTransitionAt.After(time.Now()) {
				t.Fatal("lastTransitionAt is in the future")
			}
		})
	}

	t.Run("unknown agent", func(t *testing.T) {
		rec := do(t, h, http.MethodGet, "/status/nobody."+testZone, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d", rec.Code)
		}
		if got := decodeError(t, rec); got.Error != codeAgentNotFound {
			t.Fatalf("error = %q", got.Error)
		}
	})

	t.Run("not on the agent host", func(t *testing.T) {
		if rec := getHosted(t, h, http.MethodGet, alice.FQDN, "/status/"+alice.FQDN); rec.Code != http.StatusNotFound {
			t.Fatalf("status on the agent host = %d, want 404", rec.Code)
		}
	})
}

// mustJSON encodes v.
func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// signNonce is the agent's answer: the Ed25519 signature over the nonce's
// own bytes.
func signNonce(priv ed25519.PrivateKey, nonce string) []byte {
	return ed25519.Sign(priv, []byte(nonce))
}
