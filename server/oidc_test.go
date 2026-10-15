package server

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

// testKey is one RSA key shared by every test, because generating one is
// the slowest thing these tests do.
var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("decoding %s: %v", rec.Body.String(), err)
	}
}

// TestDiscoveryIssuer pins where the issuer and its endpoints come from: the
// configured base URL when there is one, the request otherwise.
func TestDiscoveryIssuer(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		host    string
		tls     bool
		want    string
	}{
		{"configured", "https://registry.example", "other.example", false, "https://registry.example"},
		{"configured trailing slash trimmed", "https://registry.example/", "other.example", false, "https://registry.example"},
		{"configured with port", "http://localhost:8080", "127.0.0.1:8080", false, "http://localhost:8080"},
		{"derived from request", "", "localhost:9000", false, "http://localhost:9000"},
		{"derived from request over TLS", "", "registry.example", true, "https://registry.example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := New(Deps{BaseURL: tt.baseURL, IssuerKey: testKey()})
			req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
			req.Host = tt.host
			if tt.tls {
				req.TLS = &tls.ConnectionState{}
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			var doc discoveryDocument
			decodeJSON(t, rec, &doc)
			if doc.Issuer != tt.want {
				t.Fatalf("issuer = %q, want %q", doc.Issuer, tt.want)
			}
			if doc.TokenEndpoint != tt.want+"/oidc/token" {
				t.Fatalf("token_endpoint = %q, want %q", doc.TokenEndpoint, tt.want+"/oidc/token")
			}
			if doc.JWKSURI != tt.want+"/oidc/jwks.json" {
				t.Fatalf("jwks_uri = %q, want %q", doc.JWKSURI, tt.want+"/oidc/jwks.json")
			}
		})
	}
}

// TestDiscoveryMetadata checks the capability lists a token-exchange client
// reads before it talks to the token endpoint.
func TestDiscoveryMetadata(t *testing.T) {
	h := New(Deps{BaseURL: "https://registry.example"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	var doc discoveryDocument
	decodeJSON(t, rec, &doc)

	tests := []struct {
		name string
		got  []string
		want string
	}{
		{"jwt-bearer grant", doc.GrantTypesSupported, "urn:ietf:params:oauth:grant-type:jwt-bearer"},
		{"RS256", doc.IDTokenSigningAlgValuesSupported, "RS256"},
		{"id_token response type", doc.ResponseTypesSupported, "id_token"},
		{"public subjects", doc.SubjectTypesSupported, "public"},
		{"no client authentication", doc.TokenEndpointAuthMethodsSupported, "none"},
		{"openid scope", doc.ScopesSupported, "openid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !slices.Contains(tt.got, tt.want) {
				t.Fatalf("%v does not contain %q", tt.got, tt.want)
			}
		})
	}
	if len(doc.IDTokenSigningAlgValuesSupported) != 1 {
		t.Fatalf("id_token_signing_alg_values_supported = %v, want RS256 only", doc.IDTokenSigningAlgValuesSupported)
	}
	if len(doc.GrantTypesSupported) != 1 {
		t.Fatalf("grant_types_supported = %v, want the JWT-bearer grant only: nothing else is served", doc.GrantTypesSupported)
	}
}

// TestJWKS checks that the published key set holds exactly the configured
// key, labelled so a verifier can pick it by kid and alg.
func TestJWKS(t *testing.T) {
	key := testKey()
	h := New(Deps{BaseURL: "https://registry.example", IssuerKey: key})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oidc/jwks.json", nil))
	var set jwks
	decodeJSON(t, rec, &set)

	if len(set.Keys) != 1 {
		t.Fatalf("keys = %d, want exactly 1", len(set.Keys))
	}
	k := set.Keys[0]
	if k.Kty != "RSA" || k.Alg != "RS256" || k.Use != "sig" {
		t.Fatalf("key = %+v, want kty RSA, alg RS256, use sig", k)
	}
	n, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		t.Fatalf("n is not base64url: %v", err)
	}
	e, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		t.Fatalf("e is not base64url: %v", err)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	if !pub.Equal(&key.PublicKey) {
		t.Fatal("published n and e are not the configured key's public half")
	}
	if k.E != "AQAB" {
		t.Fatalf("e = %q, want AQAB (65537 as minimal big-endian bytes)", k.E)
	}
	sum := sha256.Sum256([]byte(`{"e":"` + k.E + `","kty":"RSA","n":"` + k.N + `"}`))
	if want := base64.RawURLEncoding.EncodeToString(sum[:]); k.Kid != want {
		t.Fatalf("kid = %q, want the RFC 7638 thumbprint %q", k.Kid, want)
	}
	digest := sha256.Sum256([]byte("signed by the issuer"))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("an RS256 signature by the issuer key does not verify with the published key: %v", err)
	}
}

// TestJWKSDefaultKey checks that a server built without a key still serves
// one usable key, and that two such servers do not share it.
func TestJWKSDefaultKey(t *testing.T) {
	fetch := func(h http.Handler) jwk {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oidc/jwks.json", nil))
		var set jwks
		decodeJSON(t, rec, &set)
		if len(set.Keys) != 1 {
			t.Fatalf("keys = %d, want exactly 1", len(set.Keys))
		}
		return set.Keys[0]
	}
	a := fetch(New(Deps{}))
	b := fetch(New(Deps{}))
	if a.Kid == "" || a.N == "" || a.E == "" {
		t.Fatalf("generated key = %+v, want kid, n and e", a)
	}
	if a.Kid == b.Kid {
		t.Fatal("two servers without a configured key published the same key")
	}
}

// TestOIDCRoutes pins the methods and paths of the issuer surface. The token
// endpoint is named in discovery and registered from the document; with no
// form to read it refuses the request.
func TestOIDCRoutes(t *testing.T) {
	h := New(Deps{})
	tests := []struct {
		name   string
		method string
		path   string
		want   int
	}{
		{"discovery", http.MethodGet, "/.well-known/openid-configuration", http.StatusOK},
		{"jwks", http.MethodGet, "/oidc/jwks.json", http.StatusOK},
		{"discovery post", http.MethodPost, "/.well-known/openid-configuration", http.StatusMethodNotAllowed},
		{"jwks post", http.MethodPost, "/oidc/jwks.json", http.StatusMethodNotAllowed},
		{"token endpoint without a form", http.MethodPost, "/oidc/token", http.StatusBadRequest},
		{"token endpoint get", http.MethodGet, "/oidc/token", http.StatusMethodNotAllowed},
		{"well-known root", http.MethodGet, "/.well-known/", http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.want {
				t.Fatalf("%s %s = %d, want %d", tt.method, tt.path, rec.Code, tt.want)
			}
		})
	}
}
