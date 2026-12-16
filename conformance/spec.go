// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package conformance

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// The spec suite's steps. They start from the agent's _dnsid record, as a
// relying party does, and never touch the reference API: the record was
// resolved before the run and travels on the Target.

// holdsRecord is the spec suite's Background: it takes the record the
// runner resolved before the run and parses it. A run that named no
// agent, a lookup that failed, other than one TXT record at the name, or
// a value dnsid-go does not parse each end the scenario here, so every
// spec scenario starts from a record a relying party could read.
func (w *world) holdsRecord(ctx context.Context) error {
	rec := TargetFrom(ctx).Record
	if rec == nil {
		return errors.New("the spec suite needs --agent-fqdn and --resolver, or --base-url and --resolver to register an agent")
	}
	if rec.Err != nil {
		return rec.Err
	}
	name := "_dnsid." + rec.Agent
	if len(rec.Values) != 1 {
		return fmt.Errorf("%s has %d TXT records, want exactly one", name, len(rec.Values))
	}
	parsed, err := dnsid.ParseTXTRecord(rec.Values[0])
	if err != nil {
		return fmt.Errorf("the TXT record at %s does not parse: %w", name, err)
	}
	w.record, w.fqdn = parsed, rec.Agent
	return nil
}

// fetchFromRecord fetches the document the record names under the tag,
// ku, ek or su. For ek it keeps gi as the entity, the host the document
// must be on or under.
func (w *world) fetchFromRecord(ctx context.Context, tag string) error {
	if w.record == nil {
		return errors.New("the runner holds no _dnsid record: the feature needs the spec suite's Background")
	}
	var rawURL string
	switch tag {
	case "ku":
		rawURL = w.record.KeyURI
	case "ek":
		rawURL, w.entity = w.record.EntityKeyURI, w.record.GovernanceID
	case "su":
		rawURL = w.record.StatusURI
	default:
		return fmt.Errorf("the record names no %s document", tag)
	}
	return w.fetch(ctx, rawURL)
}

// learnedOperationalKey is the Given that fetches the ku document and
// keeps its key's thumbprint as the agent's operational key, so the
// entity key can be told from it.
func (w *world) learnedOperationalKey(ctx context.Context) error {
	if err := w.fetchFromRecord(ctx, "ku"); err != nil {
		return err
	}
	_, thumbprint, err := w.answersSingleKeyJWKS(http.StatusOK)
	if err != nil {
		return err
	}
	w.operational = thumbprint
	return nil
}

// answersOperationalJWKS checks the ku document as answersSingleKeyJWKS
// reads it: one signing key with a kid and the alg EdDSA or ES256. Which key it
// is the runner cannot know, since it did not register the agent.
func (w *world) answersOperationalJWKS(want int) error {
	_, _, err := w.answersSingleKeyJWKS(want)
	return err
}

// recordVerifies checks the record the way a relying party does once it
// holds the ek document: the document holds one signing key, the record
// validates for the agent's name as dnsid-go validates one, v is the
// current profile, and sg is that key's signature over the canonical
// content.
func (w *world) recordVerifies() error {
	key, _, err := w.answersSingleKeyJWKS(http.StatusOK)
	if err != nil {
		return err
	}
	pub, err := ed25519Public(key)
	if err != nil {
		return fmt.Errorf("%s returned an entity key that is not an Ed25519 key: %w", w.what, err)
	}
	subject := "the TXT record at _dnsid." + w.fqdn
	if err := w.record.Validate(w.fqdn); err != nil {
		return fmt.Errorf("%s does not validate for %s: %w", subject, w.fqdn, err)
	}
	if w.record.Version != dnsid.DefaultPublishProfile {
		return fmt.Errorf("%s has v %q, want %q", subject, w.record.Version, dnsid.DefaultPublishProfile)
	}
	return checkSignature(subject+" carries", w.record, pub, key.Kid())
}

// ed25519Public is the Ed25519 public key a served JWK holds.
func ed25519Public(key *dnsid.JWK) (ed25519.PublicKey, error) {
	var pub ed25519.PublicKey
	if err := jwk.Export(key.Raw(), &pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// checkSignature checks a record's sg the way dnsid-go verifies one for
// the current profile: bare base64url without padding, 64 bytes, an
// Ed25519 signature over the canonical content by the entity key named
// by kid. Messages start with subject, which says where the record came
// from.
func checkSignature(subject string, rec *dnsid.TXTRecord, key ed25519.PublicKey, kid string) error {
	if strings.ContainsAny(rec.Signature, ":=") {
		return fmt.Errorf("%s sg %q, want bare base64url without padding", subject, rec.Signature)
	}
	sig, err := base64.RawURLEncoding.DecodeString(rec.Signature)
	if err != nil {
		return fmt.Errorf("%s sg that is not base64url: %w", subject, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%s a %d-byte signature, want %d", subject, len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(key, rec.CanonicalContent(), sig) {
		return fmt.Errorf("%s a signature that does not verify against the entity key %s", subject, kid)
	}
	return nil
}
