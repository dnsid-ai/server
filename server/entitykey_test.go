package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dnsid-ai/server/registry"
)

// readKeySet decodes a JWKS answer and requires exactly one key.
func readKeySet(t *testing.T, code int, body []byte) map[string]json.RawMessage {
	t.Helper()
	if code != http.StatusOK {
		t.Fatalf("status = %d; body %s", code, body)
	}
	var set keySet
	if err := json.Unmarshal(body, &set); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	if len(set.Keys) != 1 {
		t.Fatalf("keys = %d, want 1: %s", len(set.Keys), body)
	}
	return set.Keys[0]
}

// TestEntityKey reads the ek document on the entity's host for the three
// ways an operator can place the entity. The entity is on the zone (the
// default), on a name of its own, or on the base URL's own host, where
// the API answers first and the document must still be there. The key is
// the configured one, with kid its thumbprint and alg EdDSA.
func TestEntityKey(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		deps       Deps
		entityHost string
	}{
		{"entity is the zone", Deps{EntityKey: key, BaseURL: "https://registry.example"}, testZone},
		{"entity of its own", Deps{EntityKey: key, Entity: "example.test", BaseURL: "https://registry.example"}, "example.test"},
		{"entity is the base host", Deps{EntityKey: key, Entity: "registry.example", BaseURL: "https://registry.example:8443"}, "registry.example"},
		{"no base url", Deps{EntityKey: key}, testZone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newTestServer(t, tt.deps)
			rec := getHosted(t, h, http.MethodGet, tt.entityHost, registry.EntityKeyPath)
			got := readKeySet(t, rec.Code, rec.Body.Bytes())
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q", ct)
			}
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var k struct {
				Kty, Crv, X, Kid, Alg, Use string
			}
			if err := json.Unmarshal(raw, &k); err != nil {
				t.Fatal(err)
			}
			want, err := registry.Thumbprint([]byte(`{"kty":"OKP","crv":"Ed25519","x":"` + k.X + `"}`))
			if err != nil {
				t.Fatal(err)
			}
			if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Alg != registry.AlgEdDSA || k.Kid != want || k.Use != "sig" {
				t.Fatalf("key = %+v, want the thumbprint %q as kid", k, want)
			}
			x, err := base64.RawURLEncoding.DecodeString(k.X)
			if err != nil {
				t.Fatalf("x is not unpadded base64url: %v", err)
			}
			if !ed25519.PublicKey(x).Equal(pub) {
				t.Fatal("the document serves a key other than the configured one")
			}

			// The entity host serves nothing else, and with a port and
			// case the name still matches.
			if rec := getHosted(t, h, http.MethodGet, tt.entityHost+":443", registry.EntityKeyPath); rec.Code != http.StatusOK {
				t.Fatalf("with a port: %d", rec.Code)
			}
			if tt.entityHost != "registry.example" {
				if rec := getHosted(t, h, http.MethodGet, tt.entityHost, "/health"); rec.Code != http.StatusNotFound {
					t.Fatalf("GET /health on the entity host = %d, want 404", rec.Code)
				}
				if rec := getHosted(t, h, http.MethodGet, "registry.example", registry.EntityKeyPath); rec.Code != http.StatusNotFound {
					t.Fatalf("the ek document is served on the api host too: %d", rec.Code)
				}
			}
		})
	}
}

// TestEntityKeyDefault checks that a server given no key still serves
// one, the same on every read.
func TestEntityKeyDefault(t *testing.T) {
	h, _ := newTestServer(t, Deps{})
	first := readKeySet(t, http.StatusOK, getHosted(t, h, http.MethodGet, testZone, registry.EntityKeyPath).Body.Bytes())
	second := readKeySet(t, http.StatusOK, getHosted(t, h, http.MethodGet, testZone, registry.EntityKeyPath).Body.Bytes())
	if string(first["x"]) != string(second["x"]) || len(first["x"]) < 10 {
		t.Fatalf("keys differ between reads: %s / %s", first["x"], second["x"])
	}
}

// TestPublicationConfig pins the URLs the create and status responses
// report for the record's documents. ku is on the agent's name, ek on the
// entity's host, and the log reference is in this server's log with the
// agent's own stream, each under the hosting the deps describe.
func TestPublicationConfig(t *testing.T) {
	_, key := testAgentKey(t)
	tests := []struct {
		name   string
		deps   Deps
		wantEK string
		wantLR string // prefix, before the stream
	}{
		{"defaults", Deps{}, "https://" + testZone + registry.EntityKeyPath, "c2sp-tlog:testnet:https://" + testZone + "/log#"},
		{"base url", Deps{BaseURL: "http://localhost:8080"}, "http://" + testZone + registry.EntityKeyPath, "c2sp-tlog:testnet:http://localhost:8080/log#"},
		{"entity and log of their own", Deps{BaseURL: "https://registry.example", Entity: "example.test", LogPrefix: "https://registry.example/tlog", Log: newFakeLog()}, "https://example.test" + registry.EntityKeyPath, "c2sp-tlog:testnet:https://registry.example/tlog#"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, store := newTestServer(t, tt.deps)
			created := register(t, h, "alice", key)
			agent, err := store.Agent(t.Context(), created.Domain)
			if err != nil {
				t.Fatal(err)
			}
			if created.PublicationConfig.EkURL != tt.wantEK {
				t.Errorf("create ek_url = %q, want %q", created.PublicationConfig.EkURL, tt.wantEK)
			}
			if created.PublicationConfig.LogRef != tt.wantLR+agent.LogStream {
				t.Errorf("create log_ref = %q, want %q", created.PublicationConfig.LogRef, tt.wantLR+agent.LogStream)
			}
			rec := do(t, h, http.MethodGet, "/api/v1/agent/"+created.Domain+"/status", nil)
			var detail AgentDetail
			if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
				t.Fatal(err)
			}
			if detail.PublicationConfig != created.PublicationConfig {
				t.Fatalf("status publication_config %+v differs from create %+v", detail.PublicationConfig, created.PublicationConfig)
			}
		})
	}
}
