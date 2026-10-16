package scenarios

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/conformance"
)

// The token exchange as dnsid-go's OIDC client performs it. An RFC 7523
// JWT-bearer assertion signed by the agent's operational key is posted as
// a form with the audience the agent wants and the scope openid. The
// answer is a bearer token. The audience that follows stands for a relying
// party; any string the issuer echoes into the token is enough.
const (
	tokenAudience     = "https://relying-party.example"
	tokenScope        = "openid"
	tokenTypeBearer   = "Bearer"
	assertionLifetime = 5 * time.Minute
	tokenClockSkew    = 30 * time.Second
)

// Token endpoint refusals, in the shape RFC 6749 section 5.2 fixes: an
// assertion that does not verify, names an agent that is not ACTIVE or is
// otherwise unusable is invalid_grant.
const codeInvalidGrant = "invalid_grant"

// tokenResponse is the scenarios' view of a successful token answer.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope"`
}

// tokenError is the token endpoint refusing a grant: the status and the
// RFC 6749 error body.
type tokenError struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *tokenError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("HTTP %d with no error code", e.Status)
	}
	return fmt.Sprintf("HTTP %d %s: %s", e.Status, e.Code, e.Description)
}

// discoverOIDC fetches the discovery document from the base URL the way a
// DNSid SDK does. A target that serves none does not offer the OIDC
// surface, which is reported as the oidc_not_supported precondition.
func discoverOIDC(ctx context.Context, t *conformance.Target) (*oidcDiscoveryDocument, error) {
	status, body, err := t.Get(ctx, oidcDiscoveryPath)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, conformance.Preconditionf(CodeOIDCNotSupported, "GET %s returned 404: the target serves no OIDC issuer", oidcDiscoveryPath)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned %d, want 200", oidcDiscoveryPath, status)
	}
	var doc oidcDiscoveryDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("GET %s body is not a discovery document: %w", oidcDiscoveryPath, err)
	}
	return &doc, nil
}

// assertionClaims are the claims dnsid-go's CreateOIDCAssertion puts in an
// assertion addressed to issuer: the agent as iss, sub and fqdn, the issuer
// as the sole audience, iat, exp and a random jti.
func (a *agent) assertionClaims(issuer string, lifetime time.Duration) (map[string]any, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, fmt.Errorf("choosing a jti: %w", err)
	}
	now := time.Now()
	return map[string]any{
		"iss":  a.domain,
		"sub":  a.domain,
		"aud":  []string{issuer},
		"iat":  now.Unix(),
		"exp":  now.Add(lifetime).Unix(),
		"jti":  base64.RawURLEncoding.EncodeToString(b[:]),
		"fqdn": a.domain,
	}, nil
}

// assertion signs a JWT-bearer assertion for the issuer with the agent's
// operational key, exactly as dnsid-go's CreateOIDCAssertion does.
func (a *agent) assertion(issuer string) (string, error) {
	claims, err := a.assertionClaims(issuer, assertionLifetime)
	if err != nil {
		return "", err
	}
	return signJWT(a.keys, a.keys, claims)
}

// signJWT serialises a compact JWT whose header names the key of labelled
// (kid, alg and typ JWT, the header dnsid-go writes) and whose signature
// is made by signer. The two are the same provider for an honest agent;
// a scenario that forges a signature passes another signer.
func signJWT(labelled, signer *dnsid.LocalKeyProvider, claims map[string]any) (string, error) {
	key := labelled.JWK()
	if key == nil {
		return "", errors.New("the key provider has no active key")
	}
	kid, _ := key.KeyID()
	alg, _ := key.Algorithm()
	if kid == "" || alg == nil || alg.String() == "" {
		return "", errors.New("the active key has no kid or alg")
	}
	header, err := json.Marshal(map[string]any{"alg": alg.String(), "kid": kid, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encoding the claims: %w", err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig, err := signer.Sign([]byte(input))
	if err != nil {
		return "", fmt.Errorf("signing the assertion: %w", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig.Signature), nil
}

// exchangeToken posts the assertion to the issuer's token endpoint with
// the form dnsid-go's ExchangeOIDCToken sends and returns the token. A
// refusal is a *tokenError.
func exchangeToken(ctx context.Context, t *conformance.Target, doc *oidcDiscoveryDocument, assertion string) (*tokenResponse, error) {
	form := url.Values{
		"grant_type": {grantJWTBearer},
		"assertion":  {assertion},
		"audience":   {tokenAudience},
		"scope":      {tokenScope},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("building POST %s: %w", doc.TokenEndpoint, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	// The token endpoint authenticates the agent by its assertion, so no
	// API key goes with the request: a target that needs one is wrong.
	resp, err := t.WithAPIKey("").Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("reading POST %s body: %w", doc.TokenEndpoint, err)
	}
	if resp.StatusCode != http.StatusOK {
		te := &tokenError{Status: resp.StatusCode}
		_ = json.Unmarshal(raw, te)
		return nil, te
	}
	var tok tokenResponse
	if err := json.Unmarshal(raw, &tok); err != nil {
		return nil, fmt.Errorf("POST %s body is not a token response: %w", doc.TokenEndpoint, err)
	}
	switch {
	case tok.AccessToken == "":
		return nil, fmt.Errorf("POST %s returned no access_token", doc.TokenEndpoint)
	case !strings.EqualFold(tok.TokenType, tokenTypeBearer):
		return nil, fmt.Errorf("POST %s: token_type = %q, want %s", doc.TokenEndpoint, tok.TokenType, tokenTypeBearer)
	case tok.ExpiresIn < 0:
		return nil, fmt.Errorf("POST %s: expires_in = %d, want a positive number of seconds or none", doc.TokenEndpoint, tok.ExpiresIn)
	}
	return &tok, nil
}

// mintToken is the whole exchange for an agent: a fresh assertion for the
// issuer, posted to its token endpoint.
func (a *agent) mintToken(ctx context.Context, t *conformance.Target, doc *oidcDiscoveryDocument) (*tokenResponse, error) {
	assertion, err := a.assertion(doc.Issuer)
	if err != nil {
		return nil, err
	}
	return exchangeToken(ctx, t, doc, assertion)
}

// expectTokenError asserts that err is the token endpoint refusing with
// 400 and the given code, with a description, and that the description
// mentions wantIn when that is not empty.
func expectTokenError(err error, what, wantCode, wantIn string) error {
	if err == nil {
		return fmt.Errorf("%s was accepted, want HTTP 400 %s", what, wantCode)
	}
	var te *tokenError
	if !errors.As(err, &te) {
		return err
	}
	switch {
	case te.Status != http.StatusBadRequest:
		return fmt.Errorf("%s returned %w, want HTTP 400", what, te)
	case te.Code != wantCode:
		return fmt.Errorf("%s returned %w, want %s", what, te, wantCode)
	case te.Description == "":
		return fmt.Errorf("%s returned %s with no error_description", what, wantCode)
	case wantIn != "" && !strings.Contains(te.Description, wantIn):
		return fmt.Errorf("%s returned %w, want a description naming %s", what, te, wantIn)
	}
	return nil
}

// checkIssuedToken verifies the token a relying party receives the way
// dnsid-go's VerifyOIDCToken does, with the standard library. The token
// is a compact JWS whose header carries nothing but alg RS256, a kid and
// typ, signed with PKCS #1 v1.5 over SHA-256 by the key the kid selects
// in the issuer JWKS. Its claims are iss the issuer, sub the agent,
// exactly one audience equal to the one requested, an exp in the future,
// an iat not after it, and a jti.
func checkIssuedToken(token string, set oidcJWKS, issuer, subject string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("access_token has %d parts, want a compact JWS with 3", len(parts))
	}
	rawHeader, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("access_token header is not base64url: %w", err)
	}
	rawClaims, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("access_token claims are not base64url: %w", err)
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("access_token signature is not base64url: %w", err)
	}
	var header map[string]any
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		return fmt.Errorf("access_token header is not JSON: %w", err)
	}
	for name := range header {
		switch name {
		case "alg", "kid", "typ":
		default:
			return fmt.Errorf("access_token header carries %q, which dnsid-go's verifier rejects", name)
		}
	}
	alg, _ := header["alg"].(string)
	kid, _ := header["kid"].(string)
	if alg != algRS256 {
		return fmt.Errorf("access_token alg = %q, want %s", alg, algRS256)
	}
	if kid == "" {
		return errors.New("access_token header has no kid")
	}
	if typ, ok := header["typ"]; ok {
		if _, isString := typ.(string); !isString {
			return fmt.Errorf("access_token typ = %v, want a string", typ)
		}
	}
	pub, err := issuerKey(set, kid)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return fmt.Errorf("access_token signature does not verify under the issuer key %s", kid)
	}
	var claims struct {
		Iss string          `json:"iss"`
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
		Iat *int64          `json:"iat"`
		Exp *int64          `json:"exp"`
		Jti string          `json:"jti"`
	}
	if err := json.Unmarshal(rawClaims, &claims); err != nil {
		return fmt.Errorf("access_token claims are not the expected JSON: %w", err)
	}
	now := time.Now()
	switch {
	case claims.Iss != issuer:
		return fmt.Errorf("access_token iss = %q, want the issuer %q", claims.Iss, issuer)
	case claims.Sub != subject:
		return fmt.Errorf("access_token sub = %q, want the agent %q", claims.Sub, subject)
	case claims.Exp == nil || claims.Iat == nil:
		return errors.New("access_token lacks iat or exp")
	case !now.Before(time.Unix(*claims.Exp, 0)):
		return fmt.Errorf("access_token expired at %s", time.Unix(*claims.Exp, 0).UTC().Format(time.RFC3339))
	case *claims.Exp <= *claims.Iat:
		return fmt.Errorf("access_token exp %d is not after iat %d", *claims.Exp, *claims.Iat)
	case now.Add(tokenClockSkew).Before(time.Unix(*claims.Iat, 0)):
		return fmt.Errorf("access_token iat %d is in the future", *claims.Iat)
	case claims.Jti == "":
		return errors.New("access_token has no jti")
	}
	aud, err := audienceOf(claims.Aud)
	if err != nil {
		return err
	}
	if aud != tokenAudience {
		return fmt.Errorf("access_token aud = %q, want the requested audience %q", aud, tokenAudience)
	}
	return nil
}

// audienceOf reads an aud claim that dnsid-go accepts: one string, or an
// array of exactly one.
func audienceOf(raw json.RawMessage) (string, error) {
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		if one == "" {
			return "", errors.New("access_token aud is empty")
		}
		return one, nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return "", fmt.Errorf("access_token aud %s is neither a string nor an array of strings", raw)
	}
	if len(many) != 1 || many[0] == "" {
		return "", fmt.Errorf("access_token aud = %v, want exactly one audience", many)
	}
	return many[0], nil
}

// issuerKey picks the one RSA key the kid names in the issuer JWKS, as
// dnsid-go does, and returns it as a public key.
func issuerKey(set oidcJWKS, kid string) (*rsa.PublicKey, error) {
	var found *oidcJWK
	for i := range set.Keys {
		if set.Keys[i].Kid != kid {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("the issuer JWKS holds two keys with kid %q", kid)
		}
		found = &set.Keys[i]
	}
	if found == nil {
		return nil, fmt.Errorf("access_token kid %q names no key in the issuer JWKS", kid)
	}
	if err := checkRS256Key(*found); err != nil {
		return nil, fmt.Errorf("issuer key %s: %w", kid, err)
	}
	n, err := base64.RawURLEncoding.DecodeString(found.N)
	if err != nil {
		return nil, fmt.Errorf("issuer key %s: n is not base64url: %w", kid, err)
	}
	e, err := base64.RawURLEncoding.DecodeString(found.E)
	if err != nil {
		return nil, fmt.Errorf("issuer key %s: e is not base64url: %w", kid, err)
	}
	exp := new(big.Int).SetBytes(e)
	if !exp.IsInt64() || exp.Int64() > int64(^uint32(0)) {
		return nil, fmt.Errorf("issuer key %s: e is too large", kid)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp.Int64())}, nil
}

// oidcTokenExchange is the token exchange an SDK agent performs and the
// check a relying party then makes. An ACTIVE agent signs an assertion
// with its operational key and exchanges it for an RS256 token the issuer
// JWKS verifies, carrying the agent as subject and the requested audience.
// The endpoint refuses an assertion signed by another key, one addressed
// to another issuer, one presented twice, and any agent that is not
// ACTIVE, naming the state for a REVOKED or RETIRED one. Each refusal is
// invalid_grant.
func oidcTokenExchange() *conformance.Scenario {
	var doc *oidcDiscoveryDocument
	var set oidcJWKS
	var active, unverified, retired *agent
	var accepted string
	return &conformance.Scenario{
		ID:    "oidc-token-exchange",
		Suite: conformance.SuiteOIDC,
		Tags:  []string{conformance.TagRequired, "security"},
		Steps: []conformance.Step{
			{
				Name: "discover",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if doc, err = discoverOIDC(ctx, t); err != nil {
						return err
					}
					if err := errors.Join(sameOrigin("token_endpoint", doc.TokenEndpoint, doc.Issuer), sameOrigin("jwks_uri", doc.JWKSURI, doc.Issuer)); err != nil {
						return err
					}
					return getJSON(ctx, t, doc.JWKSURI, &set)
				},
			},
			{
				Name: "activate",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if active, err = newAgent(); err != nil {
						return err
					}
					if err := active.register(ctx, t); err != nil {
						return err
					}
					if err := active.answerChallenge(ctx, t); err != nil {
						return err
					}
					return active.expectReady(ctx, t)
				},
			},
			{
				Name: "token-exchange",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if accepted, err = active.assertion(doc.Issuer); err != nil {
						return err
					}
					tok, err := exchangeToken(ctx, t, doc, accepted)
					if err != nil {
						return fmt.Errorf("POST %s for an ACTIVE agent: %w", doc.TokenEndpoint, err)
					}
					if err := checkIssuedToken(tok.AccessToken, set, doc.Issuer, active.domain); err != nil {
						return err
					}
					if tok.Scope != "" && !strings.Contains(" "+tok.Scope+" ", " "+tokenScope+" ") {
						return fmt.Errorf("scope = %q, want the requested %q or none", tok.Scope, tokenScope)
					}
					return nil
				},
			},
			{
				Name: "token-rejects-bad-signature",
				Run: func(ctx context.Context, t *conformance.Target) error {
					claims, err := active.assertionClaims(doc.Issuer, assertionLifetime)
					if err != nil {
						return err
					}
					forged, err := signJWT(active.keys, dnsid.GenerateEd25519KeyProvider(), claims)
					if err != nil {
						return err
					}
					_, err = exchangeToken(ctx, t, doc, forged)
					return expectTokenError(err, "POST "+doc.TokenEndpoint+" with an assertion signed by another key", codeInvalidGrant, "")
				},
			},
			{
				Name: "token-rejects-other-issuer",
				Run: func(ctx context.Context, t *conformance.Target) error {
					elsewhere, err := active.assertion("https://other-issuer.example")
					if err != nil {
						return err
					}
					_, err = exchangeToken(ctx, t, doc, elsewhere)
					return expectTokenError(err, "POST "+doc.TokenEndpoint+" with an assertion addressed to another issuer", codeInvalidGrant, "")
				},
			},
			{
				Name: "token-rejects-replay",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := exchangeToken(ctx, t, doc, accepted)
					return expectTokenError(err, "POST "+doc.TokenEndpoint+" with an assertion already exchanged", codeInvalidGrant, "")
				},
			},
			{
				Name: "token-rejects-unverified",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if unverified, err = newAgent(); err != nil {
						return err
					}
					if err := unverified.register(ctx, t); err != nil {
						return err
					}
					_, err = unverified.mintToken(ctx, t, doc)
					return expectTokenError(err, "POST "+doc.TokenEndpoint+" for an agent that has not answered its challenge", codeInvalidGrant, "")
				},
			},
			{
				Name: "token-rejects-revoked",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if _, err := active.revoke(ctx, t, revokeReasonOwnerRequest); err != nil {
						return err
					}
					if err := active.waitRevoked(ctx, t, reasonCessationOfOperation); err != nil {
						return err
					}
					_, err := active.mintToken(ctx, t, doc)
					return expectTokenError(err, "POST "+doc.TokenEndpoint+" for a revoked agent", codeInvalidGrant, stateRevoked)
				},
			},
			{
				Name: "token-rejects-retired",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if retired, err = newAgent(); err != nil {
						return err
					}
					if err := retired.register(ctx, t); err != nil {
						return err
					}
					if err := retired.answerChallenge(ctx, t); err != nil {
						return err
					}
					if _, err := retired.retire(ctx, t); err != nil {
						return err
					}
					if _, err := retired.expectRetired(ctx, t); err != nil {
						return err
					}
					_, err = retired.mintToken(ctx, t, doc)
					return expectTokenError(err, "POST "+doc.TokenEndpoint+" for a retired agent", codeInvalidGrant, stateRetired)
				},
			},
		},
	}
}
