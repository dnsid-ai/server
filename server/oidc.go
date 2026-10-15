package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"net/http"
	"strings"
)

// Paths of the OIDC surface, relative to the issuer. The discovery path is
// fixed by OpenID Connect Discovery; the other two are this server's choice
// and reach clients only through the discovery document.
const (
	oidcDiscoveryPath = "/.well-known/openid-configuration"
	oidcJWKSPath      = "/oidc/jwks.json"
	oidcTokenPath     = "/oidc/token"
)

// Grant types the token endpoint accepts: an agent-signed JWT-bearer
// assertion (RFC 7523), which the DNSid SDKs send, and OAuth 2.0 token
// exchange (RFC 8693).
const (
	grantJWTBearer     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
)

// algRS256 is the JWS algorithm of every token this issuer signs. It is the
// one algorithm dnsid-go's OIDC verifier accepts, and the reference
// contract exists for SDK compatibility.
const algRS256 = "RS256"

// issuerKeyBits is the size of a generated issuer key.
const issuerKeyBits = 2048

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

// issuer is the OIDC issuer: the origin it is published at and the key set
// it signs with. The JWKS is computed once because the key never changes
// while the handler lives.
type issuer struct {
	baseURL string
	keys    jwks
}

// newIssuer builds the issuer from the dependencies. A nil key gets a fresh
// one, which serves a test or an embedded server but does not survive a
// restart; cmd/dnsid-server always supplies one it loaded from disk.
func newIssuer(deps Deps) issuer {
	key := deps.IssuerKey
	if key == nil {
		var err error
		if key, err = rsa.GenerateKey(rand.Reader, issuerKeyBits); err != nil {
			panic("server: generating the issuer key: " + err.Error())
		}
	}
	return issuer{
		baseURL: strings.TrimSuffix(deps.BaseURL, "/"),
		keys:    jwks{Keys: []jwk{publicJWK(&key.PublicKey)}},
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
func (i issuer) issuerURL(r *http.Request) string {
	if i.baseURL != "" {
		return i.baseURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *server) handleOIDCDiscovery(w http.ResponseWriter, r *http.Request) {
	iss := s.issuer.issuerURL(r)
	writeJSON(w, http.StatusOK, discoveryDocument{
		Issuer:                            iss,
		TokenEndpoint:                     iss + oidcTokenPath,
		JWKSURI:                           iss + oidcJWKSPath,
		GrantTypesSupported:               []string{grantJWTBearer, grantTokenExchange},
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
