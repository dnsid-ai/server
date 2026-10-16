package scenarios

import (
	"context"
	"errors"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/conformance"
)

// ProvisionAgent registers an agent through the reference API, answers
// its challenge and logs its ISSUANCE, and returns the agent's name. The
// registry then publishes its record, reports it ACTIVE, and its stream
// in the log holds the entry the record's lr leads to. It is how the core
// suite's agent code hands an agent to the spec suite: the runner calls
// it when --agent-fqdn was not given and --base-url was, and gives the
// name to Target.AgentFQDN. Against a registry without the reference API
// it fails, and the spec scenarios report missing_agent_fqdn.
func ProvisionAgent(ctx context.Context, t *conformance.Target) (string, error) {
	a, err := newAgent()
	if err != nil {
		return "", err
	}
	if err := a.register(ctx, t); err != nil {
		return "", err
	}
	if err := a.answerChallenge(ctx, t); err != nil {
		return "", err
	}
	if _, _, err := a.logIssuance(ctx, t); err != nil {
		return "", err
	}
	return a.domain, nil
}

// recordPublished proves the registry published a record for the agent
// that a relying party accepts. There is exactly one TXT at _dnsid.<name>,
// which dnsid-go parses, in the draft-01 profile, with every required
// tag. Its ku is on the agent's own name, its ek at or under gi, its su a
// URL and its lr a c2sp-tlog reference.
func recordPublished() *conformance.Scenario {
	var rec *dnsid.TXTRecord
	return &conformance.Scenario{
		ID:      "record-published",
		Suite:   conformance.SuiteSpec,
		SpecRef: "5",
		Tags:    []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "resolve-record",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					rec, err = publishedRecord(ctx, t)
					return err
				},
			},
			{
				Name: "required-tags",
				Run: func(_ context.Context, t *conformance.Target) error {
					if err := checkRecordTags(rec, t.AgentFQDN); err != nil {
						return fmt.Errorf("the record at _dnsid.%s: %w", t.AgentFQDN, err)
					}
					return nil
				},
			},
			{
				Name: "signature-present",
				Run: func(_ context.Context, t *conformance.Target) error {
					if rec.Signature == "" {
						return fmt.Errorf("the record at _dnsid.%s has no sg", t.AgentFQDN)
					}
					return nil
				},
			},
		},
	}
}

// kuOperationalKey follows the record's ku to the operational key JWKS
// on the agent's own name and checks it the way dnsid-go does. It must
// hold exactly one current key with kid its thumbprint and an alg the
// profile allows.
func kuOperationalKey() *conformance.Scenario {
	var (
		rec *dnsid.TXTRecord
		set *dnsid.JWKS
	)
	return &conformance.Scenario{
		ID:      "ku-operational-key",
		Suite:   conformance.SuiteSpec,
		SpecRef: "7.1",
		Tags:    []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "resolve-record",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if rec, err = publishedRecord(ctx, t); err != nil {
						return err
					}
					if _, err := parseKuURL(rec.KeyURI, t.AgentFQDN); err != nil {
						return fmt.Errorf("ku: %w", err)
					}
					return nil
				},
			},
			{
				Name: "fetch-jwks",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					set, err = fetchKeySet(ctx, t, rec.KeyURI)
					return err
				},
			},
			{
				Name: "one-current-key",
				Run: func(context.Context, *conformance.Target) error {
					key, err := set.CurrentOperationalSigningKey(dnsid.DefaultPublishProfile)
					if err != nil {
						return fmt.Errorf("the JWKS at %s does not serve one current operational key: %w", rec.KeyURI, err)
					}
					thumbprint, err := key.Thumbprint()
					if err != nil {
						return err
					}
					var errs []error
					if key.Kid() != thumbprint {
						errs = append(errs, fmt.Errorf("kid = %q, want the key's RFC 7638 thumbprint %q", key.Kid(), thumbprint))
					}
					if alg := key.Alg(); alg != dnsid.JoseAlgEdDSA && alg != dnsid.JoseAlgES256 {
						errs = append(errs, fmt.Errorf("alg = %q, want EdDSA or ES256", alg))
					}
					return errors.Join(errs...)
				},
			},
		},
	}
}

// ekEntityKey follows the record's ek to the entity key JWKS and checks
// it serves one record-signing key. It verifies sg with that key over the
// canonical content dnsid-go computes, and checks the entity key and the
// operational key are different key material, as the draft's two-key
// separation requires.
func ekEntityKey() *conformance.Scenario {
	var (
		rec *dnsid.TXTRecord
		key *dnsid.JWK
	)
	return &conformance.Scenario{
		ID:      "ek-entity-key",
		Suite:   conformance.SuiteSpec,
		SpecRef: "7.2",
		Tags:    []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "resolve-record",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if rec, err = publishedRecord(ctx, t); err != nil {
						return err
					}
					if _, err := parseRecordURL(rec.EntityKeyURI); err != nil {
						return fmt.Errorf("ek: %w", err)
					}
					return nil
				},
			},
			{
				Name: "fetch-jwks",
				Run: func(ctx context.Context, t *conformance.Target) error {
					set, err := fetchKeySet(ctx, t, rec.EntityKeyURI)
					if err != nil {
						return err
					}
					key, err = recordSigningKey(set, rec.EntityKeyURI)
					return err
				},
			},
			{
				Name: "signature-verifies",
				Run: func(context.Context, *conformance.Target) error {
					return verifyRecordSignature(rec, key)
				},
			},
			{
				Name: "keys-distinct",
				Run: func(ctx context.Context, t *conformance.Target) error {
					ku, err := fetchKeySet(ctx, t, rec.KeyURI)
					if err != nil {
						return err
					}
					operational, err := ku.CurrentOperationalSigningKey(dnsid.DefaultPublishProfile)
					if err != nil {
						return fmt.Errorf("the JWKS at %s does not serve one current operational key: %w", rec.KeyURI, err)
					}
					ekThumb, err := key.Thumbprint()
					if err != nil {
						return err
					}
					kuThumb, err := operational.Thumbprint()
					if err != nil {
						return err
					}
					if ekThumb == kuThumb {
						return fmt.Errorf("the entity key and the operational key are the same key material (thumbprint %s)", ekThumb)
					}
					return nil
				},
			},
		},
	}
}
