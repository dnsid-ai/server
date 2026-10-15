package scenarios

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/conformance"
)

// identityRecordResponse is the scenarios' view of the canonical record
// route's answer.
type identityRecordResponse struct {
	FQDN             string            `json:"fqdn"`
	CanonicalContent string            `json:"canonicalContent"`
	SigningKid       string            `json:"signingKid"`
	Tags             map[string]string `json:"tags"`
}

// signatureResponse is the scenarios' view of the signature route's
// answer: the records the registry publishes.
type signatureResponse struct {
	FQDN    string `json:"fqdn"`
	Status  string `json:"status"`
	Records []struct {
		Name  string `json:"name"`
		Type  string `json:"type"`
		Value string `json:"value"`
		TTL   int    `json:"ttl"`
	} `json:"records"`
}

func (a *agent) recordPath() string {
	return "/api/v1/agent/" + url.PathEscape(a.domain) + "/record"
}

func (a *agent) signaturePath() string {
	return "/api/v1/agent/" + url.PathEscape(a.domain) + "/signature"
}

// canonicalRecord asks the registry for the agent's unsigned canonical
// record, targeted at the signing key.
func (a *agent) canonicalRecord(ctx context.Context, t *conformance.Target, signingKid string) (*identityRecordResponse, error) {
	var resp identityRecordResponse
	if _, err := requestJSON(ctx, t, http.MethodPost, a.recordPath(), map[string]string{"signingKid": signingKid}, &resp); err != nil {
		return nil, fmt.Errorf("POST %s: %w", a.recordPath(), err)
	}
	return &resp, nil
}

// signedRecord asks the registry for the agent's signed record: with an
// empty signature the registry signs with its own entity key, which is
// what a managed registry does for every agent it hosts.
func (a *agent) signedRecord(ctx context.Context, t *conformance.Target, signature string) (*signatureResponse, error) {
	var resp signatureResponse
	if _, err := requestJSON(ctx, t, http.MethodPost, a.signaturePath(), map[string]string{"signature": signature}, &resp); err != nil {
		return nil, fmt.Errorf("POST %s: %w", a.signaturePath(), err)
	}
	return &resp, nil
}

// publishedRecord parses the one TXT record the signature route answers
// with and checks it is the agent's, at _dnsid.<domain>.
func (a *agent) publishedRecord(resp *signatureResponse) (*dnsid.TXTRecord, error) {
	switch {
	case resp.FQDN != a.domain:
		return nil, fmt.Errorf("POST %s: fqdn = %q, want %q", a.signaturePath(), resp.FQDN, a.domain)
	case len(resp.Records) != 1:
		return nil, fmt.Errorf("POST %s: %d records, want exactly one TXT record", a.signaturePath(), len(resp.Records))
	}
	r := resp.Records[0]
	switch {
	case !strings.EqualFold(strings.TrimSuffix(r.Name, "."), "_dnsid."+a.domain):
		return nil, fmt.Errorf("POST %s: record name = %q, want _dnsid.%s", a.signaturePath(), r.Name, a.domain)
	case !strings.EqualFold(r.Type, "TXT"):
		return nil, fmt.Errorf("POST %s: record type = %q, want TXT", a.signaturePath(), r.Type)
	case r.TTL <= 0:
		return nil, fmt.Errorf("POST %s: record ttl = %d, want a positive TTL", a.signaturePath(), r.TTL)
	}
	rec, err := dnsid.ParseTXTRecord(r.Value)
	if err != nil {
		return nil, fmt.Errorf("POST %s: the record %q is not a _dnsid record dnsid-go parses: %w", a.signaturePath(), r.Value, err)
	}
	return rec, nil
}

// identityRecord proves the registry builds the agent's _dnsid record and
// signs it with the entity key the record's ek names: the entity key
// document is fetched from the ek_url the registry reports, the unsigned
// canonical content is parsed with dnsid-go and its tags checked against
// what the registry said it would publish, the signed record is parsed
// and its sg verified with the ek key over the canonical content dnsid-go
// computes, a signature by another key is refused, and after the
// challenge is answered the registry still reports the record published
// and still signs the same content, which is what republishing on a
// transition means from this side of the API; the record in DNS itself
// is the spec suite's to read.
func identityRecord() *conformance.Scenario {
	var (
		a         *agent
		detail    *agentDetail
		ekKey     *dnsid.JWK
		canonical *identityRecordResponse
		unsigned  *dnsid.TXTRecord
	)
	return &conformance.Scenario{
		ID:    "identity-record",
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
					if err := a.register(ctx, t); err != nil {
						return err
					}
					detail, err = a.status(ctx, t)
					return err
				},
			},
			{
				Name: "ek-url-reported",
				Run: func(ctx context.Context, t *conformance.Target) error {
					pc := detail.PublicationConfig
					if pc.EkURL == "" || pc.GovernanceID == "" || pc.LogRef == "" {
						return fmt.Errorf("GET %s: publication_config lacks ek_url, governance_id or log_ref: %+v", a.statusPath(), pc)
					}
					ek, err := parseRecordURL(pc.EkURL)
					if err != nil {
						return fmt.Errorf("GET %s: publication_config.ek_url: %w", a.statusPath(), err)
					}
					if host := ek.Hostname(); host != pc.GovernanceID && !strings.HasSuffix(host, "."+pc.GovernanceID) {
						return fmt.Errorf("GET %s: ek_url host %q is not governance_id %q or under it", a.statusPath(), host, pc.GovernanceID)
					}
					set, err := fetchKeySet(ctx, t, pc.EkURL)
					if err != nil {
						return err
					}
					ekKey, err = recordSigningKey(set, pc.EkURL)
					return err
				},
			},
			{
				Name: "canonical-record",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if canonical, err = a.canonicalRecord(ctx, t, ekKey.Kid()); err != nil {
						return err
					}
					if canonical.FQDN != a.domain {
						return fmt.Errorf("POST %s: fqdn = %q, want %q", a.recordPath(), canonical.FQDN, a.domain)
					}
					if canonical.SigningKid != ekKey.Kid() {
						return fmt.Errorf("POST %s: signingKid = %q, want the ek key %q", a.recordPath(), canonical.SigningKid, ekKey.Kid())
					}
					if unsigned, err = dnsid.ParseUnsignedCanonical(canonical.CanonicalContent); err != nil {
						return fmt.Errorf("POST %s: canonicalContent %q is not unsigned canonical content dnsid-go parses: %w", a.recordPath(), canonical.CanonicalContent, err)
					}
					if err := checkRecordTags(unsigned, a.domain); err != nil {
						return fmt.Errorf("POST %s: %w", a.recordPath(), err)
					}
					pc := detail.PublicationConfig
					var errs []error
					for _, tag := range []struct{ name, got, want string }{
						{"gi", unsigned.GovernanceID, pc.GovernanceID},
						{"ek", unsigned.EntityKeyURI, pc.EkURL},
						{"ku", unsigned.KeyURI, pc.KuURL},
						{"lr", unsigned.LogRef, pc.LogRef},
					} {
						if tag.got != tag.want {
							errs = append(errs, fmt.Errorf("%s = %q, publication_config says %q", tag.name, tag.got, tag.want))
						}
					}
					for name, want := range unsigned.Tags() {
						if got := canonical.Tags[name]; got != want {
							errs = append(errs, fmt.Errorf("tags[%s] = %q, the canonical content says %q", name, got, want))
						}
					}
					if err := errors.Join(errs...); err != nil {
						return fmt.Errorf("POST %s: %w", a.recordPath(), err)
					}
					return nil
				},
			},
			{
				Name: "sign-record",
				Run: func(ctx context.Context, t *conformance.Target) error {
					resp, err := a.signedRecord(ctx, t, "")
					if err != nil {
						return err
					}
					rec, err := a.publishedRecord(resp)
					if err != nil {
						return err
					}
					if string(rec.CanonicalContent()) != canonical.CanonicalContent {
						return fmt.Errorf("POST %s: the signed record's canonical content %q is not the canonical content the registry showed %q", a.signaturePath(), rec.CanonicalContent(), canonical.CanonicalContent)
					}
					if err := verifyRecordSignature(rec, ekKey); err != nil {
						return fmt.Errorf("POST %s: %w", a.signaturePath(), err)
					}
					if resp.Status == "" {
						return fmt.Errorf("POST %s: no status in the answer", a.signaturePath())
					}
					if !detail.DNSPublished {
						return fmt.Errorf("GET %s: dns_published is false for an agent in PROVISIONING, whose record the registry publishes before the challenge is answered", a.statusPath())
					}
					return nil
				},
			},
			{
				Name: "wrong-signature-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					forged, err := a.keys.Sign([]byte(canonical.CanonicalContent))
					if err != nil {
						return fmt.Errorf("signing with the agent's key: %w", err)
					}
					_, err = requestJSON(ctx, t, http.MethodPost, a.signaturePath(), map[string]string{"signature": base64.RawURLEncoding.EncodeToString(forged.Signature)}, nil)
					return expectAPIError(err, "POST "+a.signaturePath()+" with a signature by the operational key", http.StatusBadRequest, "signature_invalid")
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
				Name: "republish-record",
				Run: func(ctx context.Context, t *conformance.Target) error {
					active, err := a.status(ctx, t)
					if err != nil {
						return err
					}
					if !active.DNSPublished {
						return fmt.Errorf("GET %s: dns_published is false for an ACTIVE agent", a.statusPath())
					}
					resp, err := a.signedRecord(ctx, t, "")
					if err != nil {
						return err
					}
					rec, err := a.publishedRecord(resp)
					if err != nil {
						return err
					}
					if string(rec.CanonicalContent()) != canonical.CanonicalContent {
						return fmt.Errorf("POST %s after activation: the record's canonical content changed to %q from %q", a.signaturePath(), rec.CanonicalContent(), canonical.CanonicalContent)
					}
					if err := verifyRecordSignature(rec, ekKey); err != nil {
						return fmt.Errorf("POST %s after activation: %w", a.signaturePath(), err)
					}
					return nil
				},
			},
			{
				Name: "unknown-agent",
				Run: func(ctx context.Context, t *conformance.Target) error {
					path := unknownAgentPath("/record")
					_, err := requestJSON(ctx, t, http.MethodPost, path, map[string]string{"signingKid": ekKey.Kid()}, nil)
					return expectAPIError(err, "POST "+path, http.StatusNotFound, "")
				},
			},
		},
	}
}
