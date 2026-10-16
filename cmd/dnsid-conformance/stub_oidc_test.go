package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// The OIDC half of stub, enough for the core suite's agent-lifecycle. It
// serves a discovery document naming the stub as issuer, a JWKS of one
// RSA key, and a token endpoint. The endpoint checks an Ed25519 assertion
// against the agent's registered key and mints an RS256 token for an
// agent that is READY.

const stubGrant = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// stubIssuerKey is shared by every stub; generating one per test is
// slower than anything else the tests do.
var stubIssuerKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

// stubIssuerJWK is the public half as the JWKS serves it, with the RFC
// 7638 thumbprint as kid.
func stubIssuerJWK() (map[string]any, string) {
	pub := &stubIssuerKey().PublicKey
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	sum := sha256.Sum256([]byte(`{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`))
	kid := base64.RawURLEncoding.EncodeToString(sum[:])
	return map[string]any{"kty": "RSA", "n": n, "e": e, "kid": kid, "alg": "RS256", "use": "sig"}, kid
}

func (s *stubAgents) registerOIDC(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		origin := "http://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                origin,
			"token_endpoint":                        origin + "/oidc/token",
			"jwks_uri":                              origin + "/oidc/jwks.json",
			"grant_types_supported":                 []string{stubGrant},
			"response_types_supported":              []string{"id_token"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /oidc/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		key, _ := stubIssuerJWK()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{key}})
	})
	mux.HandleFunc("POST /oidc/token", s.token)
}

func (s *stubAgents) token(w http.ResponseWriter, r *http.Request) {
	refuse := func(code, description string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": description})
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != stubGrant {
		refuse("unsupported_grant_type", "jwt-bearer only")
		return
	}
	parts := strings.Split(r.PostForm.Get("assertion"), ".")
	if len(parts) != 3 {
		refuse("invalid_grant", "not a compact JWS")
		return
	}
	rawClaims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Sub string   `json:"sub"`
		Aud []string `json:"aud"`
		Jti string   `json:"jti"`
	}
	_ = json.Unmarshal(rawClaims, &claims)
	origin := "http://" + r.Host
	s.mu.Lock()
	key, known := s.keys[claims.Sub]
	state := s.state[claims.Sub]
	s.mu.Unlock()
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	switch {
	case !known:
		refuse("invalid_grant", "unknown agent")
		return
	case len(claims.Aud) != 1 || claims.Aud[0] != origin:
		refuse("invalid_grant", "the assertion is addressed to another issuer")
		return
	case err != nil || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig):
		refuse("invalid_grant", "the signature does not verify")
		return
	case state != "READY":
		refuse("invalid_grant", "agent "+claims.Sub+" is "+state+", not ACTIVE")
		return
	}
	_, kid := stubIssuerJWK()
	now := time.Now()
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"})
	body, _ := json.Marshal(map[string]any{
		"iss": origin, "sub": claims.Sub, "aud": r.PostForm.Get("audience"),
		"iat": now.Unix(), "exp": now.Add(15 * time.Minute).Unix(), "jti": claims.Jti + "-token",
	})
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, stubIssuerKey(), crypto.SHA256, digest[:])
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": input + "." + base64.RawURLEncoding.EncodeToString(signature),
		"token_type":   "Bearer",
		"expires_in":   900,
		"scope":        r.PostForm.Get("scope"),
	})
}
