package scenarios

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	"github.com/dnsid-ai/server/conformance"
)

// The record as the scenarios read it. dnsid-go parses and canonicalises.
// The helpers here do what a relying party does around that: fetch the
// documents a record names and check the signature with the ek key.
// The helpers exist because the SDK's verifier is one piece that also
// needs DNS, TLS and log trust the runner does not have.

// fetchKeySet fetches a JWKS the record or the registry named and parses
// it the way a relying party does: 200, application/json, and a set
// dnsid-go accepts.
func fetchKeySet(ctx context.Context, t *conformance.Target, rawURL string) (*dnsid.JWKS, error) {
	resp, err := t.GetPublished(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned %d, want 200", rawURL, resp.Status)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return nil, fmt.Errorf("GET %s: Content-Type = %q, want application/json", rawURL, resp.Header.Get("Content-Type"))
	}
	set, err := dnsid.ParseJWKS(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("GET %s: body is not a JWKS a relying party accepts: %w", rawURL, err)
	}
	return set, nil
}

// recordSigningKey is the one current record-signing key of an ek
// document, with the checks the draft-01 profile puts on it.
func recordSigningKey(set *dnsid.JWKS, ekURL string) (*dnsid.JWK, error) {
	key, err := set.CurrentRecordSigningKey(dnsid.DefaultPublishProfile)
	if err != nil {
		return nil, fmt.Errorf("the ek document at %s does not serve one current record-signing key: %w", ekURL, err)
	}
	thumbprint, err := key.Thumbprint()
	if err != nil {
		return nil, err
	}
	var errs []error
	if key.Kid() != thumbprint {
		errs = append(errs, fmt.Errorf("ek kid = %q, want the key's RFC 7638 thumbprint %q", key.Kid(), thumbprint))
	}
	if strings.Contains(key.Kid(), "#") {
		errs = append(errs, fmt.Errorf("ek kid %q contains '#'", key.Kid()))
	}
	if alg := key.Alg(); alg != dnsid.JoseAlgEdDSA && alg != dnsid.JoseAlgES256 {
		errs = append(errs, fmt.Errorf("ek alg = %q, want EdDSA or ES256", alg))
	}
	return key, errors.Join(errs...)
}

// verifyRecordSignature checks sg over the record's canonical content, as
// dnsid-go computes it, with the key.
func verifyRecordSignature(rec *dnsid.TXTRecord, key *dnsid.JWK) error {
	if rec.Signature == "" {
		return errors.New("the record has no sg tag")
	}
	if err := verifySignature(key, rec.CanonicalContent(), rec.Signature); err != nil {
		return fmt.Errorf("sg: %w", err)
	}
	return nil
}

// verifySignature checks an unpadded base64url signature over message
// with the key: Ed25519 over the bytes, or ES256 as R||S over SHA-256,
// the two algorithms the profile allows for records and log entries.
func verifySignature(key *dnsid.JWK, message []byte, signature string) error {
	if strings.ContainsAny(signature, "=:") {
		return fmt.Errorf("signature %q is not unpadded base64url", signature)
	}
	sig, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("signature is not base64url: %w", err)
	}
	raw, err := json.Marshal(key.Raw())
	if err != nil {
		return fmt.Errorf("encoding the key: %w", err)
	}
	var jwk struct {
		Kty, Crv, X, Y string
	}
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return fmt.Errorf("decoding the key: %w", err)
	}
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return fmt.Errorf("the key's x is not base64url: %w", err)
	}
	switch key.Alg() {
	case dnsid.JoseAlgEdDSA:
		if jwk.Kty != "OKP" || jwk.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize {
			return fmt.Errorf("the key is not an Ed25519 key: kty %q crv %q", jwk.Kty, jwk.Crv)
		}
		if !ed25519.Verify(ed25519.PublicKey(x), message, sig) {
			return fmt.Errorf("the signature does not verify over %q with the key %s", message, key.Kid())
		}
	case dnsid.JoseAlgES256:
		y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
		if err != nil || jwk.Kty != "EC" || jwk.Crv != "P-256" || len(x) != 32 || len(y) != 32 {
			return fmt.Errorf("the key is not a P-256 key: kty %q crv %q", jwk.Kty, jwk.Crv)
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, append(x, y...)...))
		if err != nil {
			return fmt.Errorf("the key is not on P-256: %w", err)
		}
		if len(sig) != 64 {
			return fmt.Errorf("an ES256 signature is 64 bytes, got %d", len(sig))
		}
		digest := sha256.Sum256(message)
		if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return fmt.Errorf("the signature does not verify over %q with the key %s", message, key.Kid())
		}
	default:
		return fmt.Errorf("alg %q is not EdDSA or ES256", key.Alg())
	}
	return nil
}

// checkRecordTags checks what the draft requires of a record's tags for
// an agent with the name, beyond what dnsid-go's parser checks. It checks
// the profile, that ku is on the agent's own name, and that gi is a domain
// with ek on it or under it. su must be an absolute URL and lr a c2sp-tlog
// reference. URLs are required to be http or https, not https
// alone, because this runner might face a registry whose TLS an ingress
// terminates; a deployed registry must use https.
func checkRecordTags(rec *dnsid.TXTRecord, domain string) error {
	var errs []error
	if rec.Version != dnsid.DefaultPublishProfile {
		errs = append(errs, fmt.Errorf("v = %q, want %s", rec.Version, dnsid.DefaultPublishProfile))
	}
	if _, err := parseKuURL(rec.KeyURI, domain); err != nil {
		errs = append(errs, fmt.Errorf("ku: %w", err))
	}
	gi, err := dnsid.NormalizeFQDN(rec.GovernanceID)
	if err != nil || gi != rec.GovernanceID {
		errs = append(errs, fmt.Errorf("gi %q is not a lowercase domain name", rec.GovernanceID))
	}
	ek, err := parseRecordURL(rec.EntityKeyURI)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("ek: %w", err))
	case gi != "" && ek.Hostname() != gi && !strings.HasSuffix(ek.Hostname(), "."+gi):
		errs = append(errs, fmt.Errorf("ek host %q is not gi %q or under it", ek.Hostname(), gi))
	}
	if _, err := parseRecordURL(rec.StatusURI); err != nil {
		errs = append(errs, fmt.Errorf("su: %w", err))
	}
	if _, err := c2sptlog.ParseReference(rec.LogRef); err != nil {
		errs = append(errs, fmt.Errorf("lr %q is not a c2sp-tlog reference: %w", rec.LogRef, err))
	}
	return errors.Join(errs...)
}

// parseRecordURL checks a URL a record names: absolute, http or https,
// no credentials, no fragment.
func parseRecordURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%q is not a URL: %w", raw, err)
	}
	switch {
	case u.Scheme != "https" && u.Scheme != "http":
		return nil, fmt.Errorf("%q is not an http or https URL", raw)
	case u.Host == "":
		return nil, fmt.Errorf("%q has no host", raw)
	case u.User != nil || u.Fragment != "":
		return nil, fmt.Errorf("%q carries credentials or a fragment", raw)
	}
	return u, nil
}
