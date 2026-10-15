package scenarios

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/dnsid-ai/server/conformance"
)

// What a DNSid agent or relying party needs to find in the discovery
// document: the JWT-bearer grant the SDKs send and RS256, the one algorithm
// dnsid-go's OIDC verifier accepts.
const (
	oidcDiscoveryPath = "/.well-known/openid-configuration"
	grantJWTBearer    = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	algRS256          = "RS256"
	minModulusBits    = 2048
)

// CodeOIDCNotSupported is the precondition code for a registry that serves
// no discovery document at all: it does not offer the OIDC surface, which
// the reference contract makes optional for a second implementation.
const CodeOIDCNotSupported = "oidc_not_supported"

// oidcDiscoveryDocument is the part of the discovery document the scenario
// reads. Unknown fields are ignored.
type oidcDiscoveryDocument struct {
	Issuer                           string   `json:"issuer"`
	TokenEndpoint                    string   `json:"token_endpoint"`
	JWKSURI                          string   `json:"jwks_uri"`
	GrantTypesSupported              []string `json:"grant_types_supported"`
	ResponseTypesSupported           []string `json:"response_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
}

type oidcJWKS struct {
	Keys []oidcJWK `json:"keys"`
}

type oidcJWK struct {
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// oidcDiscovery fetches the discovery document from the base URL the way a
// DNSid SDK does, checks it names the base URL as its issuer and endpoints
// on the same origin, then fetches the issuer JWKS and checks it holds
// exactly one labelled RS256 key.
func oidcDiscovery() *conformance.Scenario {
	var doc oidcDiscoveryDocument
	var set oidcJWKS
	return &conformance.Scenario{
		ID:    "oidc-discovery",
		Suite: conformance.SuiteOIDC,
		Tags:  []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "fetch-discovery",
				Run: func(ctx context.Context, t *conformance.Target) error {
					status, body, err := t.Get(ctx, oidcDiscoveryPath)
					if err != nil {
						return err
					}
					if status == http.StatusNotFound {
						return conformance.Preconditionf(CodeOIDCNotSupported, "GET %s returned 404: the target serves no OIDC issuer", oidcDiscoveryPath)
					}
					if status != http.StatusOK {
						return fmt.Errorf("GET %s returned %d, want 200", oidcDiscoveryPath, status)
					}
					if err := json.Unmarshal(body, &doc); err != nil {
						return fmt.Errorf("GET %s body is not a discovery document: %w", oidcDiscoveryPath, err)
					}
					return nil
				},
			},
			{
				Name: "issuer-matches",
				Run: func(_ context.Context, t *conformance.Target) error {
					want := strings.TrimRight(t.BaseURL, "/")
					if strings.HasSuffix(doc.Issuer, "/") {
						return fmt.Errorf("issuer %q ends in a slash, which the SDKs reject", doc.Issuer)
					}
					if doc.Issuer != want {
						return fmt.Errorf("issuer = %q, want the base URL %q", doc.Issuer, want)
					}
					return nil
				},
			},
			{
				Name: "endpoints-same-origin",
				Run: func(context.Context, *conformance.Target) error {
					return errors.Join(
						sameOrigin("token_endpoint", doc.TokenEndpoint, doc.Issuer),
						sameOrigin("jwks_uri", doc.JWKSURI, doc.Issuer),
					)
				},
			},
			{
				Name: "grant-and-algorithm",
				Run: func(context.Context, *conformance.Target) error {
					var errs []error
					if !slices.Contains(doc.GrantTypesSupported, grantJWTBearer) {
						errs = append(errs, fmt.Errorf("grant_types_supported %v lacks %s", doc.GrantTypesSupported, grantJWTBearer))
					}
					if !slices.Contains(doc.IDTokenSigningAlgValuesSupported, algRS256) {
						errs = append(errs, fmt.Errorf("id_token_signing_alg_values_supported %v lacks %s", doc.IDTokenSigningAlgValuesSupported, algRS256))
					}
					if len(doc.ResponseTypesSupported) == 0 {
						errs = append(errs, errors.New("response_types_supported is empty"))
					}
					return errors.Join(errs...)
				},
			},
			{
				Name: "fetch-jwks",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return getJSON(ctx, t, doc.JWKSURI, &set)
				},
			},
			{
				Name: "one-rs256-key",
				Run: func(context.Context, *conformance.Target) error {
					if len(set.Keys) != 1 {
						return fmt.Errorf("jwks holds %d keys, want exactly 1", len(set.Keys))
					}
					return checkRS256Key(set.Keys[0])
				},
			},
		},
	}
}

// getJSON fetches an absolute URL the target handed out, such as a
// jwks_uri, requires 200 and decodes the body into v. Target.Get only
// takes a path under the base URL.
func getJSON(ctx context.Context, t *conformance.Target, rawURL string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("building GET %s: %w", rawURL, err)
	}
	resp, err := t.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading GET %s body: %w", rawURL, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned %d, want 200", rawURL, resp.StatusCode)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("GET %s body is not the expected JSON: %w", rawURL, err)
	}
	return nil
}

// sameOrigin checks that the endpoint named field is an absolute URL with a
// path on the same scheme and host as the issuer, which is what the DNSid
// SDKs require of every endpoint a discovery document names.
func sameOrigin(field, rawURL, issuer string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%s %q is not a URL: %w", field, rawURL, err)
	}
	base, err := url.Parse(issuer)
	if err != nil {
		return fmt.Errorf("issuer %q is not a URL: %w", issuer, err)
	}
	switch {
	case u.Scheme == "" || u.Host == "":
		return fmt.Errorf("%s %q is not an absolute URL", field, rawURL)
	case u.Path == "":
		return fmt.Errorf("%s %q has no path", field, rawURL)
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return fmt.Errorf("%s %q carries credentials, a query or a fragment", field, rawURL)
	case u.Scheme != base.Scheme || u.Host != base.Host:
		return fmt.Errorf("%s %q is not on the issuer's origin %s", field, rawURL, issuer)
	}
	return nil
}

// checkRS256Key requires the labelled RSA signing key dnsid-go selects on:
// kty RSA, alg RS256, use sig or absent, a kid, and a modulus of at least
// 2048 bits.
func checkRS256Key(k oidcJWK) error {
	var errs []error
	if k.Kty != "RSA" {
		errs = append(errs, fmt.Errorf("kty = %q, want RSA", k.Kty))
	}
	if k.Alg != algRS256 {
		errs = append(errs, fmt.Errorf("alg = %q, want %s", k.Alg, algRS256))
	}
	if k.Use != "" && k.Use != "sig" {
		errs = append(errs, fmt.Errorf("use = %q, want sig or absent", k.Use))
	}
	if k.Kid == "" {
		errs = append(errs, errors.New("kid is empty"))
	}
	if n, err := base64.RawURLEncoding.DecodeString(k.N); err != nil {
		errs = append(errs, fmt.Errorf("n is not base64url: %w", err))
	} else if bits := len(n) * 8; bits < minModulusBits {
		errs = append(errs, fmt.Errorf("n is %d bits, want at least %d", bits, minModulusBits))
	}
	if _, err := base64.RawURLEncoding.DecodeString(k.E); err != nil || k.E == "" {
		errs = append(errs, fmt.Errorf("e %q is not a base64url exponent", k.E))
	}
	return errors.Join(errs...)
}
