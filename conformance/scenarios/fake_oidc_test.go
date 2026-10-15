package scenarios_test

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

// The OIDC half of the fake registry: a discovery document naming itself
// as issuer, a JWKS of one RSA key, and a token endpoint. The endpoint
// exchanges an agent's Ed25519-signed JWT-bearer assertion for an RS256
// token the way dnsid-server does, with knobs to answer wrongly.

const fakeGrantJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// fakeIssuerKey is the one issuer key every fake shares, since generating
// one is the slowest thing these tests do; otherIssuerKey is a key no
// fake publishes.
var (
	fakeIssuerKey  = sync.OnceValue(generateRSAKey)
	otherIssuerKey = sync.OnceValue(generateRSAKey)
)

func generateRSAKey() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
}

// rsaJWK renders pub as a signing JWK with the RFC 7638 thumbprint as kid,
// and returns the kid too.
func rsaJWK(pub *rsa.PublicKey) (map[string]any, string) {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	sum := sha256.Sum256([]byte(`{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`))
	kid := base64.RawURLEncoding.EncodeToString(sum[:])
	return map[string]any{"kty": "RSA", "n": n, "e": e, "kid": kid, "alg": "RS256", "use": "sig"}, kid
}

// signRS256 serialises a compact JWS of the header and claims signed by
// key with PKCS #1 v1.5 over SHA-256.
func signRS256(key *rsa.PrivateKey, header, claims map[string]any) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fakeRegistry) discovery(w http.ResponseWriter, r *http.Request) {
	origin := "http://" + r.Host
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                origin,
		"token_endpoint":                        origin + "/oidc/token",
		"jwks_uri":                              origin + "/oidc/jwks.json",
		"grant_types_supported":                 []string{fakeGrantJWTBearer},
		"response_types_supported":              []string{"id_token"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (f *fakeRegistry) issuerJWKS(w http.ResponseWriter, _ *http.Request) {
	key, _ := rsaJWK(&fakeIssuerKey().PublicKey)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{key}})
}

// refuse answers the token endpoint's refusal in the RFC 6749 shape, or
// as the defects say.
func (f *fakeRegistry) refuse(w http.ResponseWriter, code, description string) {
	if f.tokenRefusalCode != "" {
		code = f.tokenRefusalCode
	}
	status := http.StatusBadRequest
	if f.tokenRefusalHTTP != 0 {
		status = f.tokenRefusalHTTP
	}
	body := map[string]string{"error": code, "error_description": description}
	if f.tokenNoReason {
		delete(body, "error_description")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeRegistry) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		f.refuse(w, "invalid_request", err.Error())
		return
	}
	if r.PostForm.Get("grant_type") != fakeGrantJWTBearer {
		f.refuse(w, "unsupported_grant_type", "jwt-bearer only")
		return
	}
	assertion, audience := r.PostForm.Get("assertion"), r.PostForm.Get("audience")
	if assertion == "" || audience == "" {
		f.refuse(w, "invalid_request", "assertion and audience are required")
		return
	}
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		f.refuse(w, "invalid_grant", "not a compact JWS")
		return
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		f.refuse(w, "invalid_grant", "claims are not base64url")
		return
	}
	var claims struct {
		Iss string   `json:"iss"`
		Sub string   `json:"sub"`
		Aud []string `json:"aud"`
		Exp int64    `json:"exp"`
		Jti string   `json:"jti"`
	}
	if err := json.Unmarshal(rawClaims, &claims); err != nil {
		f.refuse(w, "invalid_grant", "claims are not JSON")
		return
	}
	origin := "http://" + r.Host
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.agents[claims.Sub]
	switch {
	case f.tokenRefuseAll:
		f.refuse(w, "invalid_grant", "refused")
		return
	case a == nil || claims.Iss != claims.Sub:
		f.refuse(w, "invalid_grant", "unknown agent")
		return
	case !f.tokenAnyAudience && (len(claims.Aud) != 1 || claims.Aud[0] != origin):
		f.refuse(w, "invalid_grant", "the assertion is addressed to another issuer")
		return
	case time.Now().Unix() >= claims.Exp:
		f.refuse(w, "invalid_grant", "the assertion has expired")
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if !f.tokenAnySig && (err != nil || !ed25519.Verify(a.key, []byte(parts[0]+"."+parts[1]), sig)) {
		f.refuse(w, "invalid_grant", "the signature does not verify")
		return
	}
	allowed := a.state == "ACTIVE" ||
		(a.state == "PROVISIONING" && f.tokenUnverified) ||
		(a.state == "REVOKED" && f.tokenForRevoked) ||
		(a.state == "RETIRED" && f.tokenForRetired)
	if !allowed {
		description := "agent " + a.domain + " is " + a.state + ", not ACTIVE"
		if f.tokenStateless {
			description = "the agent may not have a token"
		}
		f.refuse(w, "invalid_grant", description)
		return
	}
	if f.jtis[claims.Jti] && !f.tokenReplay {
		f.refuse(w, "invalid_grant", "the assertion was already exchanged")
		return
	}
	if f.jtis == nil {
		f.jtis = map[string]bool{}
	}
	f.jtis[claims.Jti] = true

	now := time.Now()
	_, kid := rsaJWK(&fakeIssuerKey().PublicKey)
	header := map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"}
	if f.tokenAlg != "" {
		header["alg"] = f.tokenAlg
	}
	if f.tokenNoKid {
		delete(header, "kid")
	}
	if f.tokenExtraHeader {
		header["jku"] = origin + "/oidc/jwks.json"
	}
	issued := map[string]any{
		"iss": origin,
		"sub": a.domain,
		"aud": audience,
		"iat": now.Unix(),
		"exp": now.Add(15 * time.Minute).Unix(),
		"jti": claims.Jti + "-token",
	}
	if f.tokenIss != "" {
		issued["iss"] = f.tokenIss
	}
	if f.tokenSub != "" {
		issued["sub"] = f.tokenSub
	}
	if f.tokenAud != nil {
		issued["aud"] = f.tokenAud
	}
	if f.tokenNoJTI {
		delete(issued, "jti")
	}
	if f.tokenExpired {
		issued["exp"] = now.Add(-time.Minute).Unix()
	}
	key := fakeIssuerKey()
	if f.tokenOtherKey {
		key = otherIssuerKey()
	}
	resp := map[string]any{
		"access_token": signRS256(key, header, issued),
		"token_type":   "Bearer",
		"expires_in":   int64(15 * time.Minute / time.Second),
		"scope":        r.PostForm.Get("scope"),
	}
	if f.tokenType != "" {
		resp["token_type"] = f.tokenType
	}
	if f.tokenNoAccess {
		delete(resp, "access_token")
	}
	if f.tokenScope != "" {
		resp["scope"] = f.tokenScope
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
