package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dnsid-ai/server/registry"
)

// The token endpoint's refusals, in the vocabulary RFC 6749 section 5.2
// fixes. They travel in OAuthError, not ErrorResponse, because that is
// what an OAuth client, dnsid-go's among them, decodes.
const (
	oauthInvalidRequest       = "invalid_request"
	oauthInvalidGrant         = "invalid_grant"
	oauthUnsupportedGrantType = "unsupported_grant_type"
)

// tokenTypeBearer is the token_type of every token the issuer mints.
const tokenTypeBearer = "Bearer"

// What the issuer tolerates of an assertion's time claims. The longest
// life an assertion can claim is dnsid-go's maximum, so a client at its
// limit is accepted and one minted for a day is not. The skew is how far
// ahead of this server's clock an iat or nbf can be.
const (
	maxAssertionLifetime = 15 * time.Minute
	assertionClockSkew   = 30 * time.Second
)

// grantError is a refusal of the grant: the code and the description the
// OAuthError body carries. Every refusal is answered 400.
type grantError struct {
	code        string
	description string
}

func (e *grantError) Error() string { return e.code + ": " + e.description }

// invalidGrant is the refusal of an assertion that does not earn a token.
func invalidGrant(format string, args ...any) error {
	return &grantError{code: oauthInvalidGrant, description: fmt.Sprintf(format, args...)}
}

// assertionHeader is the JOSE header of an assertion as this server reads
// it: the algorithm, which must be the operational key's own, the key the
// agent signed with, which must be the one it registered, and the type.
type assertionHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// assertionClaims are the claims of an assertion as this server reads
// them, the RFC 7523 set. The time claims are pointers so an absent one
// can be told from zero; aud is raw because it can be a string or a list.
type assertionClaims struct {
	Iss string          `json:"iss"`
	Sub string          `json:"sub"`
	Aud json.RawMessage `json:"aud"`
	Iat *int64          `json:"iat"`
	Nbf *int64          `json:"nbf"`
	Exp *int64          `json:"exp"`
	Jti string          `json:"jti"`
}

// assertion is a parsed JWT-bearer assertion: its header and claims, the
// signing input the signature covers, and the signature.
type assertion struct {
	header assertionHeader
	claims assertionClaims
	input  []byte
	sig    []byte
}

// parseAssertion reads the compact JWS serialisation. Every component is
// unpadded base64url, strictly, as dnsid-go both writes and reads it.
func parseAssertion(raw string) (*assertion, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, invalidGrant("the assertion is not a compact JWS of three parts")
	}
	header, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, invalidGrant("the assertion's header is not base64url")
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, invalidGrant("the assertion's claims are not base64url")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return nil, invalidGrant("the assertion's signature is not base64url")
	}
	var a assertion
	if err := json.Unmarshal(header, &a.header); err != nil {
		return nil, invalidGrant("the assertion's header is not a JSON object")
	}
	if err := json.Unmarshal(payload, &a.claims); err != nil {
		return nil, invalidGrant("the assertion's claims are not a JSON object")
	}
	a.input = []byte(parts[0] + "." + parts[1])
	a.sig = sig
	return &a, nil
}

// audience reads an aud claim as dnsid-go writes it: a list of one, or a
// string. Anything else, including two audiences, is refused: the
// assertion is for this issuer alone.
func (c assertionClaims) audience() (string, error) {
	var one string
	if err := json.Unmarshal(c.Aud, &one); err == nil && one != "" {
		return one, nil
	}
	var many []string
	if err := json.Unmarshal(c.Aud, &many); err != nil || len(many) != 1 || many[0] == "" {
		return "", invalidGrant("the assertion must carry exactly one audience")
	}
	return many[0], nil
}

// checkClaims refuses an assertion whose claims are not an agent's own
// request to this issuer, made now. iss and sub must be the same name,
// and the one audience this issuer or its token endpoint. iat, exp and
// jti must be present, with exp after iat and not more than
// maxAssertionLifetime later. Nothing is in the future beyond the skew
// and nothing is expired.
func checkClaims(c assertionClaims, issuerURL string, now time.Time) error {
	switch {
	case c.Sub == "":
		return invalidGrant("the assertion has no sub")
	case c.Iss != c.Sub:
		return invalidGrant("the assertion's iss %q is not its sub %q: an agent asserts itself", c.Iss, c.Sub)
	case c.Jti == "":
		return invalidGrant("the assertion has no jti")
	case c.Iat == nil || c.Exp == nil:
		return invalidGrant("the assertion lacks iat or exp")
	}
	aud, err := c.audience()
	if err != nil {
		return err
	}
	if aud != issuerURL && aud != issuerURL+oidcTokenPath {
		return invalidGrant("the assertion is addressed to %q, not to this issuer %q", aud, issuerURL)
	}
	iat, exp := time.Unix(*c.Iat, 0), time.Unix(*c.Exp, 0)
	switch {
	case !now.Before(exp):
		return invalidGrant("the assertion expired at %s", exp.UTC().Format(time.RFC3339))
	case !exp.After(iat):
		return invalidGrant("the assertion's exp is not after its iat")
	case exp.Sub(iat) > maxAssertionLifetime:
		return invalidGrant("the assertion lives %s, longer than the %s allowed", exp.Sub(iat), maxAssertionLifetime)
	case iat.After(now.Add(assertionClockSkew)):
		return invalidGrant("the assertion's iat is in the future")
	case c.Nbf != nil && time.Unix(*c.Nbf, 0).After(now.Add(assertionClockSkew)):
		return invalidGrant("the assertion is not yet valid")
	}
	return nil
}

// checkSignature refuses an assertion not signed by the agent's
// registered operational key: the header must name the key's own
// algorithm and, when it names a key, the registered key's thumbprint,
// and the signature must verify under the key.
func checkSignature(a *assertion, operationalKey []byte) error {
	alg, err := registry.KeyAlgorithm(operationalKey)
	if err != nil {
		return err
	}
	if a.header.Alg != alg {
		return invalidGrant("the assertion's alg %q is not the operational key's %s", a.header.Alg, alg)
	}
	if a.header.Typ != "" && !strings.EqualFold(a.header.Typ, "JWT") {
		return invalidGrant("the assertion's typ %q is not JWT", a.header.Typ)
	}
	if a.header.Kid != "" {
		kid, err := registry.Thumbprint(operationalKey)
		if err != nil {
			return err
		}
		if a.header.Kid != kid {
			return invalidGrant("the assertion's kid %q is not the registered operational key %q", a.header.Kid, kid)
		}
	}
	if err := registry.VerifySignature(operationalKey, a.input, a.sig); err != nil {
		if errors.Is(err, registry.ErrSignatureInvalid) {
			return invalidGrant("the assertion's signature does not verify under the agent's operational key")
		}
		return err
	}
	return nil
}

// exchange is the grant. The assertion is parsed and its claims checked,
// the agent it names is looked up, and its signature is verified under
// the agent's registered key. The agent must be ACTIVE and the assertion
// must not have been exchanged before; then a token is minted. A refusal
// is a *grantError; any other error is the server's own.
func (s *server) exchange(r *http.Request, raw, audience string) (string, error) {
	now := time.Now()
	issuerURL := s.issuer.issuerURL(r)
	a, err := parseAssertion(raw)
	if err != nil {
		return "", err
	}
	if err := checkClaims(a.claims, issuerURL, now); err != nil {
		return "", err
	}
	agent, _, err := s.registry.Lookup(r.Context(), a.claims.Sub)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		return "", invalidGrant("no agent named %q is registered here", a.claims.Sub)
	case err != nil:
		return "", err
	}
	if err := checkSignature(a, agent.OperationalKey.JWK); err != nil {
		return "", err
	}
	if agent.State != registry.StateActive {
		return "", invalidGrant("agent %s is %s, not ACTIVE", agent.FQDN, agent.State)
	}
	if !s.issuer.used.remember(agent.FQDN+"\x00"+a.claims.Jti, time.Unix(*a.claims.Exp, 0), now) {
		return "", invalidGrant("the assertion %q of agent %s was already exchanged", a.claims.Jti, agent.FQDN)
	}
	return s.issuer.mint(issuerURL, agent.FQDN, audience, now)
}

// writeOAuthError answers a refused token request in the RFC 6749 shape.
// The headers are the ones section 5 of that RFC requires of every token
// response, refused or not.
func writeOAuthError(w http.ResponseWriter, code, description string) {
	noStore(w)
	writeJSON(w, http.StatusBadRequest, OAuthError{Error: code, ErrorDescription: description})
}

// noStore marks a token response as not to be cached, per RFC 6749
// section 5.1.
func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

// ExchangeToken implements ServerInterface: POST /oidc/token, the OAuth
// 2.0 JWT-bearer grant as dnsid-go's OIDC client performs it. The form
// carries grant_type, the agent-signed assertion, the audience the token
// is for and an optional scope, which is echoed. The agent is
// authenticated by its assertion alone, so the route takes no API key.
func (s *server) ExchangeToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, oauthInvalidRequest, "the body is not a form: "+err.Error())
		return
	}
	grant := r.PostForm.Get("grant_type")
	switch {
	case grant == "":
		writeOAuthError(w, oauthInvalidRequest, "grant_type is required")
		return
	case grant != grantJWTBearer:
		writeOAuthError(w, oauthUnsupportedGrantType, "grant_type "+grant+" is not supported; this issuer accepts "+grantJWTBearer)
		return
	}
	raw, audience := r.PostForm.Get("assertion"), r.PostForm.Get("audience")
	switch {
	case raw == "":
		writeOAuthError(w, oauthInvalidRequest, "assertion is required")
		return
	case audience == "":
		writeOAuthError(w, oauthInvalidRequest, "audience is required")
		return
	}
	token, err := s.exchange(r, raw, audience)
	var refusal *grantError
	switch {
	case errors.As(err, &refusal):
		writeOAuthError(w, refusal.code, refusal.description)
		return
	case err != nil:
		noStore(w)
		writeError(w, http.StatusInternalServerError, codeInternal, "minting the token failed")
		return
	}
	noStore(w)
	writeJSON(w, http.StatusOK, TokenResponse{
		AccessToken: token,
		TokenType:   tokenTypeBearer,
		ExpiresIn:   int64(s.issuer.lifetime / time.Second),
		Scope:       r.PostForm.Get("scope"),
	})
}
