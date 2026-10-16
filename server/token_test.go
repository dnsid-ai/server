package server

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/oidc"

	"github.com/dnsid-ai/server/registry"
)

const (
	testIssuer   = "https://registry.example"
	testAudience = "https://api.example"
)

// thumbprint is the kid the server expects an assertion to name: the
// registered key's RFC 7638 thumbprint, whatever kid the registration
// carried.
func thumbprint(t *testing.T, key JWK) string {
	t.Helper()
	raw, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	kid, err := registry.Thumbprint(raw)
	if err != nil {
		t.Fatal(err)
	}
	return kid
}

// agentClaims are the claims dnsid-go's CreateOIDCAssertion writes for an
// agent asking issuer for a token, valid for five minutes from now.
func agentClaims(domain, issuer string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":  domain,
		"sub":  domain,
		"aud":  []string{issuer},
		"iat":  now.Unix(),
		"exp":  now.Add(5 * time.Minute).Unix(),
		"jti":  base64.RawURLEncoding.EncodeToString([]byte(now.Format(time.RFC3339Nano) + domain)),
		"fqdn": domain,
	}
}

// signAssertion serialises the header and claims as a compact JWS signed
// by priv over the signing input, as dnsid-go signs an assertion.
func signAssertion(t *testing.T, priv ed25519.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(input)))
}

// tokenForm is the form dnsid-go's ExchangeOIDCToken posts.
func tokenForm(assertion string) url.Values {
	return url.Values{
		"grant_type": {grantJWTBearer},
		"assertion":  {assertion},
		"audience":   {testAudience},
		"scope":      {"openid"},
	}
}

// postToken posts a form to the token endpoint.
func postToken(t *testing.T, h http.Handler, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, oidcTokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// decodeOAuthError reads a refusal and checks it has the RFC 6749 shape,
// the 400 status and the no-store headers.
func decodeOAuthError(t *testing.T, rec *httptest.ResponseRecorder) OAuthError {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	var body OAuthError
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding %s: %v", rec.Body.String(), err)
	}
	if body.Error == "" || body.ErrorDescription == "" {
		t.Fatalf("refusal %+v lacks a code or a description", body)
	}
	return body
}

// issuedToken is a minted token taken apart and verified under the
// issuer key, the way a relying party reads it.
type issuedToken struct {
	header assertionHeader
	claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Jti string `json:"jti"`
	}
}

// verifyIssued checks the token is an RS256 JWS by the issuer key whose
// header carries nothing but alg, kid and typ, and returns its parts.
func verifyIssued(t *testing.T, token string, pub *rsa.PublicKey) issuedToken {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	rawHeader, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(rawHeader, &members); err != nil {
		t.Fatal(err)
	}
	if len(members) != 3 || members["alg"] != algRS256 || members["typ"] != "JWT" {
		t.Fatalf("header = %v, want alg RS256, kid and typ JWT only", members)
	}
	rawClaims, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("signature does not verify under the issuer key: %v", err)
	}
	var tok issuedToken
	if err := json.Unmarshal(rawHeader, &tok.header); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawClaims, &tok.claims); err != nil {
		t.Fatalf("claims %s: %v", rawClaims, err)
	}
	return tok
}

// tokenServer is a server with a configured issuer and one ACTIVE agent.
func tokenServer(t *testing.T, deps Deps) (http.Handler, *registry.MemoryStore, string, ed25519.PrivateKey, JWK) {
	t.Helper()
	deps.BaseURL = testIssuer
	deps.IssuerKey = testKey()
	h, store := newTestServer(t, deps)
	priv, key := testAgentKey(t)
	domain := activate(t, h, store, "alice", priv, key)
	return h, store, domain, priv, key
}

func TestExchangeToken(t *testing.T) {
	h, _, domain, priv, key := tokenServer(t, Deps{})
	header := map[string]any{"alg": "EdDSA", "kid": thumbprint(t, key), "typ": "JWT"}

	tests := []struct {
		name   string
		header map[string]any
		claims func(c map[string]any)
		form   func(f url.Values)
	}{
		{"as dnsid-go sends it", header, nil, nil},
		{"audience is the token endpoint", header, func(c map[string]any) { c["aud"] = []string{testIssuer + oidcTokenPath} }, nil},
		{"audience as a string", header, func(c map[string]any) { c["aud"] = testIssuer }, nil},
		{"no kid", map[string]any{"alg": "EdDSA", "typ": "JWT"}, nil, nil},
		{"no typ", map[string]any{"alg": "EdDSA", "kid": thumbprint(t, key)}, nil, nil},
		{"extra claims", header, func(c map[string]any) { c["scope"] = "x"; c["nbf"] = c["iat"] }, nil},
		{"at dnsid-go's longest lifetime", header, func(c map[string]any) { c["exp"] = c["iat"].(int64) + int64(maxAssertionLifetime/time.Second) }, nil},
		{"no scope", header, nil, func(f url.Values) { f.Del("scope") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := agentClaims(domain, testIssuer)
			if tt.claims != nil {
				tt.claims(claims)
			}
			form := tokenForm(signAssertion(t, priv, tt.header, claims))
			if tt.form != nil {
				tt.form(form)
			}
			rec := postToken(t, h, form)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", cc)
			}
			var resp TokenResponse
			decodeJSON(t, rec, &resp)
			if resp.TokenType != "Bearer" || resp.ExpiresIn != int64(defaultTokenLifetime/time.Second) || resp.Scope != form.Get("scope") || resp.IDToken != "" {
				t.Fatalf("response = %+v", resp)
			}
			tok := verifyIssued(t, resp.AccessToken, &testKey().PublicKey)
			if tok.header.Kid != publicJWK(&testKey().PublicKey).Kid {
				t.Fatalf("kid = %q, want the issuer JWKS kid", tok.header.Kid)
			}
			c := tok.claims
			switch {
			case c.Iss != testIssuer:
				t.Fatalf("iss = %q", c.Iss)
			case c.Sub != domain:
				t.Fatalf("sub = %q, want %q", c.Sub, domain)
			case c.Aud != testAudience:
				t.Fatalf("aud = %q, want %q", c.Aud, testAudience)
			case c.Exp-c.Iat != int64(defaultTokenLifetime/time.Second):
				t.Fatalf("exp - iat = %d", c.Exp-c.Iat)
			case time.Now().Unix()-c.Iat > 5:
				t.Fatalf("iat = %d is not now", c.Iat)
			case c.Jti == "":
				t.Fatal("no jti")
			}
		})
	}
}

func TestExchangeTokenLifetime(t *testing.T) {
	h, _, domain, priv, key := tokenServer(t, Deps{TokenLifetime: time.Minute})
	header := map[string]any{"alg": "EdDSA", "kid": thumbprint(t, key), "typ": "JWT"}
	rec := postToken(t, h, tokenForm(signAssertion(t, priv, header, agentClaims(domain, testIssuer))))
	var resp TokenResponse
	decodeJSON(t, rec, &resp)
	tok := verifyIssued(t, resp.AccessToken, &testKey().PublicKey)
	if resp.ExpiresIn != 60 || tok.claims.Exp-tok.claims.Iat != 60 {
		t.Fatalf("expires_in = %d, exp - iat = %d, want 60", resp.ExpiresIn, tok.claims.Exp-tok.claims.Iat)
	}
}

// TestExchangeTokenIssuerFromRequest: with no base URL the issuer is the
// request's origin, and that is the audience an assertion must name.
func TestExchangeTokenIssuerFromRequest(t *testing.T) {
	h, store := newTestServer(t, Deps{IssuerKey: testKey()})
	priv, key := testAgentKey(t)
	domain := activate(t, h, store, "alice", priv, key)
	header := map[string]any{"alg": "EdDSA", "kid": thumbprint(t, key), "typ": "JWT"}
	for _, tt := range []struct {
		aud  string
		want int
	}{
		{"http://example.com", http.StatusOK},
		{testIssuer, http.StatusBadRequest},
	} {
		rec := postToken(t, h, tokenForm(signAssertion(t, priv, header, agentClaims(domain, tt.aud))))
		if rec.Code != tt.want {
			t.Fatalf("aud %s: status = %d, want %d: %s", tt.aud, rec.Code, tt.want, rec.Body.String())
		}
	}
}

func TestExchangeTokenRefusals(t *testing.T) {
	h, store, alice, priv, key := tokenServer(t, Deps{})
	kid := thumbprint(t, key)
	header := map[string]any{"alg": "EdDSA", "kid": kid, "typ": "JWT"}
	otherPriv, _ := testAgentKey(t)

	bobPriv, bobKey := testAgentKey(t)
	bob := register(t, h, "bob", bobKey).Domain
	carolPriv, carolKey := testAgentKey(t)
	carol := activate(t, h, store, "carol", carolPriv, carolKey)
	if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+carol+"/revoke", RevokeAgentRequest{Reason: OwnerRequest}); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
	}
	davePriv, daveKey := testAgentKey(t)
	dave := activate(t, h, store, "dave", davePriv, daveKey)
	if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+dave+"/retire", nil); rec.Code != http.StatusOK {
		t.Fatalf("retire = %d: %s", rec.Code, rec.Body.String())
	}

	assertionFor := func(domain string, priv ed25519.PrivateKey, key JWK, mutate func(c map[string]any)) string {
		claims := agentClaims(domain, testIssuer)
		if mutate != nil {
			mutate(claims)
		}
		return signAssertion(t, priv, map[string]any{"alg": "EdDSA", "kid": thumbprint(t, key), "typ": "JWT"}, claims)
	}
	withHeader := func(hdr map[string]any, mutate func(c map[string]any)) string {
		claims := agentClaims(alice, testIssuer)
		if mutate != nil {
			mutate(claims)
		}
		return signAssertion(t, priv, hdr, claims)
	}
	tests := []struct {
		name     string
		form     url.Values
		wantCode string
		wantIn   string
	}{
		{"no grant type", url.Values{"assertion": {"x"}, "audience": {testAudience}}, oauthInvalidRequest, "grant_type"},
		{"another grant type", url.Values{"grant_type": {"client_credentials"}, "assertion": {"x"}, "audience": {testAudience}}, oauthUnsupportedGrantType, "client_credentials"},
		{"no assertion", url.Values{"grant_type": {grantJWTBearer}, "audience": {testAudience}}, oauthInvalidRequest, "assertion"},
		{"no audience", url.Values{"grant_type": {grantJWTBearer}, "assertion": {"x"}}, oauthInvalidRequest, "audience"},
		{"not a jws", tokenForm("not.a.jws.at.all"), oauthInvalidGrant, "compact JWS"},
		{"padded base64", tokenForm(strings.ReplaceAll(withHeader(header, nil), ".", "=.")), oauthInvalidGrant, "base64url"},
		{"alg none", tokenForm(withHeader(map[string]any{"alg": "none", "kid": kid}, nil)), oauthInvalidGrant, "alg"},
		{"alg of another key type", tokenForm(withHeader(map[string]any{"alg": "ES256", "kid": kid}, nil)), oauthInvalidGrant, "alg"},
		{"kid of another key", tokenForm(withHeader(map[string]any{"alg": "EdDSA", "kid": "k1"}, nil)), oauthInvalidGrant, "kid"},
		{"typ not jwt", tokenForm(withHeader(map[string]any{"alg": "EdDSA", "typ": "at+jwt"}, nil)), oauthInvalidGrant, "typ"},
		{"iss is not sub", tokenForm(withHeader(header, func(c map[string]any) { c["iss"] = "someone-else." + testZone })), oauthInvalidGrant, "iss"},
		{"no sub", tokenForm(withHeader(header, func(c map[string]any) { delete(c, "sub"); delete(c, "iss") })), oauthInvalidGrant, "sub"},
		{"unknown agent", tokenForm(assertionFor("nobody."+testZone, priv, key, nil)), oauthInvalidGrant, "no agent"},
		{"addressed to another issuer", tokenForm(withHeader(header, func(c map[string]any) { c["aud"] = []string{"https://other.example"} })), oauthInvalidGrant, "not to this issuer"},
		{"two audiences", tokenForm(withHeader(header, func(c map[string]any) { c["aud"] = []string{testIssuer, "https://other.example"} })), oauthInvalidGrant, "exactly one audience"},
		{"no audience claim", tokenForm(withHeader(header, func(c map[string]any) { delete(c, "aud") })), oauthInvalidGrant, "audience"},
		{"expired", tokenForm(withHeader(header, func(c map[string]any) { c["iat"] = c["iat"].(int64) - 600; c["exp"] = c["iat"].(int64) + 60 })), oauthInvalidGrant, "expired"},
		{"exp before iat", tokenForm(withHeader(header, func(c map[string]any) { c["exp"] = c["iat"].(int64) - 1 })), oauthInvalidGrant, "exp"},
		{"lives too long", tokenForm(withHeader(header, func(c map[string]any) { c["exp"] = c["iat"].(int64) + 3600 })), oauthInvalidGrant, "longer"},
		{"iat in the future", tokenForm(withHeader(header, func(c map[string]any) { c["iat"] = c["iat"].(int64) + 120; c["exp"] = c["iat"].(int64) + 60 })), oauthInvalidGrant, "future"},
		{"nbf in the future", tokenForm(withHeader(header, func(c map[string]any) { c["nbf"] = c["iat"].(int64) + 120 })), oauthInvalidGrant, "not yet valid"},
		{"no exp", tokenForm(withHeader(header, func(c map[string]any) { delete(c, "exp") })), oauthInvalidGrant, "exp"},
		{"no iat", tokenForm(withHeader(header, func(c map[string]any) { delete(c, "iat") })), oauthInvalidGrant, "iat"},
		{"no jti", tokenForm(withHeader(header, func(c map[string]any) { delete(c, "jti") })), oauthInvalidGrant, "jti"},
		{"signed by another key", tokenForm(signAssertion(t, otherPriv, header, agentClaims(alice, testIssuer))), oauthInvalidGrant, "does not verify"},
		{"agent still provisioning", tokenForm(assertionFor(bob, bobPriv, bobKey, nil)), oauthInvalidGrant, "PROVISIONING"},
		{"agent revoked", tokenForm(assertionFor(carol, carolPriv, carolKey, nil)), oauthInvalidGrant, "REVOKED"},
		{"agent retired", tokenForm(assertionFor(dave, davePriv, daveKey, nil)), oauthInvalidGrant, "RETIRED"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decodeOAuthError(t, postToken(t, h, tt.form))
			if got.Error != tt.wantCode || !strings.Contains(got.ErrorDescription, tt.wantIn) {
				t.Fatalf("refusal = %+v, want %s mentioning %q", got, tt.wantCode, tt.wantIn)
			}
		})
	}
}

// TestExchangeTokenReplay: an assertion is exchanged once; the same jti
// again is refused, a fresh one is accepted, and an agent's jti does not
// block another agent's.
func TestExchangeTokenReplay(t *testing.T) {
	h, store, alice, priv, key := tokenServer(t, Deps{})
	header := map[string]any{"alg": "EdDSA", "kid": thumbprint(t, key), "typ": "JWT"}
	claims := agentClaims(alice, testIssuer)
	first := signAssertion(t, priv, header, claims)
	if rec := postToken(t, h, tokenForm(first)); rec.Code != http.StatusOK {
		t.Fatalf("first exchange = %d: %s", rec.Code, rec.Body.String())
	}
	if got := decodeOAuthError(t, postToken(t, h, tokenForm(first))); got.Error != oauthInvalidGrant || !strings.Contains(got.ErrorDescription, "already exchanged") {
		t.Fatalf("replay = %+v", got)
	}
	// The same jti in a new assertion is still the same jti.
	if got := decodeOAuthError(t, postToken(t, h, tokenForm(signAssertion(t, priv, header, claims)))); got.Error != oauthInvalidGrant {
		t.Fatalf("re-signed replay = %+v", got)
	}
	fresh := agentClaims(alice, testIssuer)
	fresh["jti"] = "another"
	if rec := postToken(t, h, tokenForm(signAssertion(t, priv, header, fresh))); rec.Code != http.StatusOK {
		t.Fatalf("fresh jti = %d: %s", rec.Code, rec.Body.String())
	}
	bobPriv, bobKey := testAgentKey(t)
	bob := activate(t, h, store, "bob", bobPriv, bobKey)
	bobClaims := agentClaims(bob, testIssuer)
	bobClaims["jti"] = claims["jti"]
	if rec := postToken(t, h, tokenForm(signAssertion(t, bobPriv, map[string]any{"alg": "EdDSA", "kid": thumbprint(t, bobKey)}, bobClaims))); rec.Code != http.StatusOK {
		t.Fatalf("another agent with the same jti = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestUsedAssertions(t *testing.T) {
	var used usedAssertions
	now := time.Now()
	if !used.remember("a", now.Add(time.Minute), now) {
		t.Fatal("first use refused")
	}
	if used.remember("a", now.Add(time.Minute), now.Add(30*time.Second)) {
		t.Fatal("second use within the lifetime accepted")
	}
	if !used.remember("a", now.Add(2*time.Minute), now.Add(time.Minute)) {
		t.Fatal("use after the first expired refused")
	}
	if len(used.expires) != 1 {
		t.Fatalf("%d entries kept, want the expired one swept", len(used.expires))
	}
}

// TestExchangeTokenWithSDK is the compatibility check. dnsid-go's OIDC
// profile mints a token through discovery and the token endpoint, and
// verifies it through discovery and the issuer JWKS, for both key types
// an agent can register. After revocation the SDK sees invalid_grant
// naming the state.
func TestExchangeTokenWithSDK(t *testing.T) {
	providers := map[string]func() *dnsid.LocalKeyProvider{
		"Ed25519": dnsid.GenerateEd25519KeyProvider,
		"ES256":   dnsid.GenerateES256KeyProvider,
	}
	for name, generate := range providers {
		t.Run(name, func(t *testing.T) {
			h, _ := newTestServer(t, Deps{IssuerKey: testKey()})
			srv := httptest.NewServer(h)
			defer srv.Close()
			kp := generate()
			raw, err := json.Marshal(kp.JWK())
			if err != nil {
				t.Fatal(err)
			}
			var key JWK
			if err := json.Unmarshal(raw, &key); err != nil {
				t.Fatal(err)
			}
			created := register(t, h, "sdk", key)
			var detail AgentDetail
			decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent/"+created.Domain+"/status", nil), &detail)
			sig, err := kp.Sign([]byte(detail.Challenge))
			if err != nil {
				t.Fatal(err)
			}
			rec := do(t, h, http.MethodPost, "/api/v1/agent/"+created.Domain+"/challenge", ChallengeRequest{Nonce: detail.Challenge, Signature: base64.RawURLEncoding.EncodeToString(sig.Signature)})
			if rec.Code != http.StatusAccepted {
				t.Fatalf("challenge = %d: %s", rec.Code, rec.Body.String())
			}

			profile := oidc.New(nil, created.Domain, kp, oidc.Config{AllowHTTPLoopbackIssuer: true, AllowedIssuers: []string{srv.URL}})
			tok, err := profile.GetOIDCToken(t.Context(), oidc.OIDCTokenExchangeOptions{Issuer: srv.URL, Audience: testAudience})
			if err != nil {
				t.Fatalf("GetOIDCToken: %v", err)
			}
			if tok.TokenType != "Bearer" || tok.ExpiresIn != int64(defaultTokenLifetime/time.Second) || tok.Scope != "openid" {
				t.Fatalf("token = %+v", tok)
			}
			noSubject := false
			subject, err := profile.VerifyOIDCToken(t.Context(), tok.AccessToken, oidc.VerifyOIDCTokenOptions{Issuer: srv.URL, Audience: testAudience, VerifyDnsidSubject: &noSubject})
			if err != nil {
				t.Fatalf("VerifyOIDCToken: %v", err)
			}
			if subject.Subject != created.Domain || subject.Issuer != srv.URL || subject.Audience != testAudience {
				t.Fatalf("verified = %+v", subject)
			}
			if _, err := profile.VerifyOIDCToken(t.Context(), tok.AccessToken, oidc.VerifyOIDCTokenOptions{Issuer: srv.URL, Audience: "https://other.example", VerifyDnsidSubject: &noSubject}); err == nil {
				t.Fatal("the token verified for another audience")
			}

			if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+created.Domain+"/revoke", RevokeAgentRequest{Reason: KeyCompromise}); rec.Code != http.StatusOK {
				t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
			}
			_, err = profile.GetOIDCToken(t.Context(), oidc.OIDCTokenExchangeOptions{Issuer: srv.URL, Audience: testAudience})
			var refusal *oidc.TokenExchangeError
			if !errors.As(err, &refusal) {
				t.Fatalf("GetOIDCToken after revocation: %v, want a TokenExchangeError", err)
			}
			if refusal.StatusCode != http.StatusBadRequest || refusal.Code != oauthInvalidGrant || !strings.Contains(refusal.Description, "REVOKED") {
				t.Fatalf("refusal = %+v", refusal)
			}
		})
	}
}

// TestIssuerKeyThumbprintMatchesJWKS pins that the kid a token carries is
// the kid the JWKS publishes, which is how a verifier finds the key.
func TestIssuerKeyThumbprintMatchesJWKS(t *testing.T) {
	iss := newIssuer(Deps{IssuerKey: testKey()})
	if iss.kid != iss.keys.Keys[0].Kid {
		t.Fatalf("kid %q, JWKS kid %q", iss.kid, iss.keys.Keys[0].Kid)
	}
}
