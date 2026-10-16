package server

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Paths of the OIDC surface, relative to the issuer. The discovery path is
// fixed by OpenID Connect Discovery; the other two are this server's choice
// and reach clients only through the discovery document.
const (
	oidcDiscoveryPath = "/.well-known/openid-configuration"
	oidcJWKSPath      = "/oidc/jwks.json"
	oidcTokenPath     = "/oidc/token"
)

// grantJWTBearer is the one grant the token endpoint accepts: an
// agent-signed JWT-bearer assertion (RFC 7523), which the DNSid SDKs send.
const grantJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// algRS256 is the JWS algorithm of every token this issuer signs. It is the
// one algorithm dnsid-go's OIDC verifier accepts, and the reference
// contract exists for SDK compatibility.
const algRS256 = "RS256"

// issuerKeyBits is the size of a generated issuer key.
const issuerKeyBits = 2048

// defaultTokenLifetime is how long a token the issuer mints is valid when
// Deps.TokenLifetime is zero: short, as the SDKs advise, and long enough
// for a relying party's clock to be off by the skew they allow.
const defaultTokenLifetime = 15 * time.Minute

// discoveryDocument is the JSON body of the OIDC discovery document. It
// carries the fields OpenID Connect Discovery requires of every provider
// plus those a token-exchange client needs; there is no authorization
// endpoint because the issuer never talks to a browser.
type discoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
}

// jwks is a JSON Web Key Set (RFC 7517) as the issuer publishes it.
type jwks struct {
	Keys []jwk `json:"keys"`
}

// jwk is one RSA public key in the representation of RFC 7518 section 6.3.
type jwk struct {
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// issuer is the OIDC issuer: the origin it is published at, the key it
// signs with and the key set it publishes, how long its tokens live, and
// the assertions it has already exchanged. The JWKS is computed once
// because the key never changes while the handler lives.
type issuer struct {
	baseURL  string
	key      *rsa.PrivateKey
	kid      string
	keys     jwks
	lifetime time.Duration
	used     usedAssertions
}

// newIssuer builds the issuer from the dependencies. A nil key gets a fresh
// one, which serves a test or an embedded server but does not survive a
// restart; cmd/dnsid-server always supplies one it loaded from disk.
func newIssuer(deps Deps) *issuer {
	key := deps.IssuerKey
	if key == nil {
		var err error
		if key, err = rsa.GenerateKey(rand.Reader, issuerKeyBits); err != nil {
			panic("server: generating the issuer key: " + err.Error())
		}
	}
	lifetime := deps.TokenLifetime
	if lifetime <= 0 {
		lifetime = defaultTokenLifetime
	}
	pub := publicJWK(&key.PublicKey)
	return &issuer{
		baseURL:  strings.TrimSuffix(deps.BaseURL, "/"),
		key:      key,
		kid:      pub.Kid,
		keys:     jwks{Keys: []jwk{pub}},
		lifetime: lifetime,
	}
}

// publicJWK renders pub as a signing JWK. The kid is the RFC 7638
// thumbprint, so it is stable across restarts and derivable by anyone who
// holds the key.
func publicJWK(pub *rsa.PublicKey) jwk {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	// The thumbprint input is the required members in lexicographic order
	// with no whitespace, exactly as RFC 7638 section 3 prescribes.
	sum := sha256.Sum256([]byte(`{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`))
	return jwk{
		Kty: "RSA",
		N:   n,
		E:   e,
		Kid: base64.RawURLEncoding.EncodeToString(sum[:]),
		Alg: algRS256,
		Use: "sig",
	}
}

// issuerURL is the issuer for one request: the configured base URL, or,
// when none is configured, the origin the request arrived on.
func (i *issuer) issuerURL(r *http.Request) string {
	if i.baseURL != "" {
		return i.baseURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// mint signs a token for the agent named sub, addressed to aud, valid from
// now for the issuer's lifetime. The token is an RS256 JWT whose header
// carries only alg, kid and typ, which is all dnsid-go's verifier allows,
// and whose claims are iss, sub, aud, iat, exp and a random jti.
func (i *issuer) mint(iss, sub, aud string, now time.Time) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("choosing a jti: %w", err)
	}
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}{algRS256, i.kid, "JWT"})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Jti string `json:"jti"`
	}{iss, sub, aud, now.Unix(), now.Add(i.lifetime).Unix(), base64.RawURLEncoding.EncodeToString(b[:])})
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("signing the token: %w", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// usedAssertions remembers the jti of every assertion exchanged until it
// expires, so an assertion cannot be exchanged twice. It lives in the
// process: a restart forgets, which is as long as any assertion is
// valid. The zero value is ready to use.
type usedAssertions struct {
	mu      sync.Mutex
	expires map[string]time.Time
}

// remember records the key as used until exp and reports whether it was
// new. Entries past their expiry are dropped as it goes, so the map is
// bounded by the assertions exchanged in one assertion lifetime.
func (u *usedAssertions) remember(key string, exp, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for k, e := range u.expires {
		if !now.Before(e) {
			delete(u.expires, k)
		}
	}
	if _, seen := u.expires[key]; seen {
		return false
	}
	if u.expires == nil {
		u.expires = map[string]time.Time{}
	}
	u.expires[key] = exp
	return true
}

func (s *server) handleOIDCDiscovery(w http.ResponseWriter, r *http.Request) {
	iss := s.issuer.issuerURL(r)
	writeJSON(w, http.StatusOK, discoveryDocument{
		Issuer:                            iss,
		TokenEndpoint:                     iss + oidcTokenPath,
		JWKSURI:                           iss + oidcJWKSPath,
		GrantTypesSupported:               []string{grantJWTBearer},
		ResponseTypesSupported:            []string{"id_token"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{algRS256},
		TokenEndpointAuthMethodsSupported: []string{"none"},
		ScopesSupported:                   []string{"openid"},
	})
}

func (s *server) handleOIDCJWKS(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.issuer.keys)
}
