package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dnsid-ai/server/registry"
)

// testP256Key returns a fresh P-256 public JWK as the request carries it,
// with no kid and no alg.
func testP256Key(t *testing.T) JWK {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return JWK{"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(point[1:33]), "y": base64.RawURLEncoding.EncodeToString(point[33:])}
}

// getHosted sends a GET for path with the Host header set to host.
func getHosted(t *testing.T, h http.Handler, method, host, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestOperationalKey registers agents with both key types and reads each
// one's JWKS on its own name: one key, the registered members verbatim,
// kid the thumbprint, alg for the type. The agents are in PROVISIONING,
// which is enough: the record is published before the challenge is
// answered.
func TestOperationalKey(t *testing.T) {
	_, okp := testAgentKey(t) // kid "k1", alg EdDSA
	ec := testP256Key(t)      // no kid, no alg
	tests := []struct {
		name    string
		key     JWK
		wantAlg string
	}{
		{"ed25519", okp, registry.AlgEdDSA},
		{"p-256", ec, registry.AlgES256},
	}
	h, _ := newTestServer(t, Deps{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			created := register(t, h, tt.name, tt.key)
			rec := getHosted(t, h, http.MethodGet, created.Domain, operationalKeyPath)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d; body %s", rec.Code, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q", ct)
			}
			var set operationalKeySet
			if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil {
				t.Fatalf("decoding %s: %v", rec.Body.String(), err)
			}
			if len(set.Keys) != 1 {
				t.Fatalf("keys = %d, want 1: %s", len(set.Keys), rec.Body.String())
			}
			got := set.Keys[0]
			registered, err := json.Marshal(tt.key)
			if err != nil {
				t.Fatal(err)
			}
			thumbprint, err := registry.Thumbprint(registered)
			if err != nil {
				t.Fatal(err)
			}
			if string(got["kid"]) != `"`+thumbprint+`"` || string(got["alg"]) != `"`+tt.wantAlg+`"` {
				t.Fatalf("kid = %s alg = %s, want %q and %q", got["kid"], got["alg"], thumbprint, tt.wantAlg)
			}
			for member, value := range tt.key {
				if member == "kid" || member == "alg" {
					continue
				}
				if string(got[member]) != `"`+value.(string)+`"` {
					t.Errorf("%s = %s, want %q verbatim", member, got[member], value)
				}
			}
		})
	}

	t.Run("host with a port and case", func(t *testing.T) {
		rec := getHosted(t, h, http.MethodGet, "Ed25519."+testZone+":443", operationalKeyPath)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d; body %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("other paths on the agent host are 404", func(t *testing.T) {
		for _, path := range []string{"/", "/.well-known/openid-configuration", "/oidc/jwks.json", "/health", "/jwks.json"} {
			if rec := getHosted(t, h, http.MethodGet, "ed25519."+testZone, path); rec.Code != http.StatusNotFound {
				t.Errorf("GET %s = %d, want 404", path, rec.Code)
			}
		}
	})

	t.Run("writes are 405", func(t *testing.T) {
		if rec := getHosted(t, h, http.MethodPost, "ed25519."+testZone, operationalKeyPath); rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST = %d, want 405", rec.Code)
		}
	})

	t.Run("not served on the api host", func(t *testing.T) {
		if rec := getHosted(t, h, http.MethodGet, "registry.example", operationalKeyPath); rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s on the api host = %d, want 404", operationalKeyPath, rec.Code)
		}
	})

	t.Run("not served for an unregistered name", func(t *testing.T) {
		if rec := getHosted(t, h, http.MethodGet, "nobody."+testZone, operationalKeyPath); rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s on an unregistered name = %d, want 404", operationalKeyPath, rec.Code)
		}
	})
}

// TestOperationalKeyURL pins where ku_url points: the agent's own name
// under the base URL's scheme, https when there is none, in both the
// create and the status response.
func TestOperationalKeyURL(t *testing.T) {
	_, key := testAgentKey(t)
	tests := []struct {
		name    string
		baseURL string
		want    string
	}{
		{"no base url is https", "", "https://alice." + testZone + operationalKeyPath},
		{"http base url", "http://localhost:8080", "http://alice." + testZone + operationalKeyPath},
		{"https base url with a port", "https://registry.example:8443", "https://alice." + testZone + operationalKeyPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newTestServer(t, Deps{BaseURL: tt.baseURL})
			created := register(t, h, "alice", key)
			if created.PublicationConfig.KuURL != tt.want {
				t.Fatalf("create ku_url = %q, want %q", created.PublicationConfig.KuURL, tt.want)
			}
			rec := do(t, h, http.MethodGet, "/api/v1/agent/"+created.Domain+"/status", nil)
			var detail AgentDetail
			if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
				t.Fatal(err)
			}
			if detail.PublicationConfig.KuURL != tt.want {
				t.Fatalf("status ku_url = %q, want %q", detail.PublicationConfig.KuURL, tt.want)
			}
		})
	}
}

func TestAgentScheme(t *testing.T) {
	tests := []struct {
		baseURL string
		want    string
	}{
		{"", "https"},
		{"https://registry.example", "https"},
		{"http://localhost:8080", "http"},
		{"ftp://x", "https"},
		{"://bad", "https"},
	}
	for _, tt := range tests {
		if got := agentScheme(tt.baseURL); got != tt.want {
			t.Errorf("agentScheme(%q) = %q, want %q", tt.baseURL, got, tt.want)
		}
	}
}
