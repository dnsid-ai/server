package scenarios

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/conformance"
)

// agentJWKS proves the registry hosts the agent's operational key on the
// agent's own name, where the ku URL of its record points. The scenario
// registers, answers the challenge, reads ku_url from the status document
// and fetches it. The JWKS must hold exactly one current key with the kid
// and alg the draft-01 profile requires. That key must be the one the
// agent registered. dnsid-go parses and judges the document, so the check
// is the one a relying party makes.
//
// The runner cannot resolve the agent's name, and the registry under test
// might sit behind an ingress that terminates TLS for it. The document is
// therefore fetched from --base-url with the Host header set to the ku
// URL's host, which is the request an ingress forwards. Target.GetHosted
// does that. The ku URL's scheme is checked to be http or https but not
// followed.
func agentJWKS() *conformance.Scenario {
	var a *agent
	var ku *url.URL
	var set *dnsid.JWKS
	var key *dnsid.JWK
	return &conformance.Scenario{
		ID:    "agent-jwks",
		Suite: conformance.SuiteCore,
		Tags:  []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "register",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if a, err = newAgent(); err != nil {
						return err
					}
					return a.register(ctx, t)
				},
			},
			{
				Name: "answer-challenge",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if err := a.answerChallenge(ctx, t); err != nil {
						return err
					}
					return a.expectReady(ctx, t)
				},
			},
			{
				Name: "ku-url-reported",
				Run: func(ctx context.Context, t *conformance.Target) error {
					detail, err := a.status(ctx, t)
					if err != nil {
						return err
					}
					ku, err = parseKuURL(detail.PublicationConfig.KuURL, a.domain)
					if err != nil {
						return fmt.Errorf("GET %s: publication_config.ku_url: %w", a.statusPath(), err)
					}
					return nil
				},
			},
			{
				Name: "fetch-jwks",
				Run: func(ctx context.Context, t *conformance.Target) error {
					resp, err := t.GetHosted(ctx, ku.Host, ku.RequestURI())
					if err != nil {
						return err
					}
					if resp.Status != http.StatusOK {
						return fmt.Errorf("GET %s on host %s returned %d, want 200", ku.RequestURI(), ku.Host, resp.Status)
					}
					if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
						return fmt.Errorf("GET %s on host %s: Content-Type = %q, want application/json", ku.RequestURI(), ku.Host, resp.Header.Get("Content-Type"))
					}
					if set, err = dnsid.ParseJWKS(resp.Body); err != nil {
						return fmt.Errorf("GET %s on host %s: body is not a JWKS a relying party accepts: %w", ku.RequestURI(), ku.Host, err)
					}
					return nil
				},
			},
			{
				Name: "one-current-key",
				Run: func(context.Context, *conformance.Target) error {
					var err error
					if key, err = set.CurrentOperationalSigningKey(dnsid.DefaultPublishProfile); err != nil {
						return fmt.Errorf("the JWKS at %s does not serve one current operational key: %w", ku, err)
					}
					thumbprint, err := key.Thumbprint()
					if err != nil {
						return err
					}
					var errs []error
					if key.Kid() != thumbprint {
						errs = append(errs, fmt.Errorf("kid = %q, want the key's RFC 7638 thumbprint %q", key.Kid(), thumbprint))
					}
					if strings.Contains(key.Kid(), "#") {
						errs = append(errs, fmt.Errorf("kid %q contains '#', which signers cannot carry in domain#kid", key.Kid()))
					}
					if key.Alg() != dnsid.JoseAlgEdDSA {
						errs = append(errs, fmt.Errorf("alg = %q, want %s for the Ed25519 key the agent registered", key.Alg(), dnsid.JoseAlgEdDSA))
					}
					return errors.Join(errs...)
				},
			},
			{
				Name: "key-matches-registered",
				Run: func(context.Context, *conformance.Target) error {
					registered := a.keys.JWK()
					if registered == nil {
						return errors.New("the key provider has no active key")
					}
					sum, err := registered.Thumbprint(crypto.SHA256)
					if err != nil {
						return fmt.Errorf("computing the registered key's thumbprint: %w", err)
					}
					want := base64.RawURLEncoding.EncodeToString(sum)
					got, err := key.Thumbprint()
					if err != nil {
						return err
					}
					if got != want {
						return fmt.Errorf("the JWKS serves a key with thumbprint %s, the agent registered %s", got, want)
					}
					return nil
				},
			},
		},
	}
}

// parseKuURL checks the ku URL the registry reported: an absolute http or
// https URL with a path, on the agent's own name, which is where the draft
// requires the operational key to be served.
func parseKuURL(raw, domain string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("empty; the registry does not say where the operational key is served")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%q is not a URL: %w", raw, err)
	}
	host := u.Hostname()
	if h, _, err := net.SplitHostPort(u.Host); err == nil {
		host = h
	}
	switch {
	case u.Scheme != "https" && u.Scheme != "http":
		return nil, fmt.Errorf("%q is not an http or https URL", raw)
	case u.Host == "" || u.Path == "":
		return nil, fmt.Errorf("%q is not an absolute URL with a path", raw)
	case u.User != nil || u.Fragment != "":
		return nil, fmt.Errorf("%q carries credentials or a fragment", raw)
	case !strings.EqualFold(strings.TrimSuffix(host, "."), domain):
		return nil, fmt.Errorf("%q is not on the agent's own name %s", raw, domain)
	}
	return u, nil
}
