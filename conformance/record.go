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
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// recordPath is the reference API's canonical record route for an agent.
func recordPath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/record"
}

// learnedEntityKey is the Given that fetches the entity key document and
// keeps the key it holds: its kid, which the record names as the signing
// key, and its public key, which the record's signature verifies against.
func (w *world) learnedEntityKey(ctx context.Context) error {
	if err := w.fetchEntityKey(ctx); err != nil {
		return err
	}
	key, err := w.entityJWKS(http.StatusOK)
	if err != nil {
		return err
	}
	pub, err := ed25519Public(key)
	if err != nil {
		return fmt.Errorf("%s returned an entity key that is not an Ed25519 key: %w", w.what, err)
	}
	w.entityKid, w.entityKey = key.Kid(), pub
	return nil
}

// ed25519Public is the Ed25519 public key a served JWK holds.
func ed25519Public(key *dnsid.JWK) (ed25519.PublicKey, error) {
	var pub ed25519.PublicKey
	if err := jwk.Export(key.Raw(), &pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// askCanonicalRecord posts the record request the way dnsid-go's client
// does, naming the entity key as the key that signs.
func (w *world) askCanonicalRecord(ctx context.Context) error {
	body, err := json.Marshal(map[string]string{"signingKid": w.entityKid})
	if err != nil {
		return fmt.Errorf("encoding the record request: %w", err)
	}
	path := recordPath(w.agent.domain)
	status, header, raw, err := TargetFrom(ctx).Post(ctx, path, body)
	return w.sent("POST "+path, status, header, raw, err)
}

// answersCanonicalRecord checks the record answer: the agent's fqdn, the
// entity key's kid as signingKid, canonical content that dnsid-go parses
// as an unsigned record of the current profile, tags equal to that
// record's, and the record's gi, ek, ku, su and lr equal to what the
// status published, with no cu since the runner registered none.
func (w *world) answersCanonicalRecord(want int) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	if fqdn, _ := w.body["fqdn"].(string); fqdn != w.agent.domain {
		return fmt.Errorf("%s returned fqdn %q, want %q as registered", w.what, fqdn, w.agent.domain)
	}
	if kid, _ := w.body["signingKid"].(string); kid != w.entityKid {
		return fmt.Errorf("%s returned signingKid %q, want the entity key's %q", w.what, kid, w.entityKid)
	}
	canonical, _ := w.body["canonicalContent"].(string)
	if canonical == "" {
		return fmt.Errorf("%s returned no canonicalContent", w.what)
	}
	rec, err := dnsid.ParseUnsignedCanonical(canonical)
	if err != nil {
		return fmt.Errorf("%s returned canonicalContent that dnsid-go does not parse: %w", w.what, err)
	}
	tags := stringMap(w.body["tags"])
	if tags == nil {
		return fmt.Errorf("%s returned no tags", w.what)
	}
	if !maps.Equal(tags, rec.Tags()) {
		return fmt.Errorf("%s returned tags %v, want the canonical content's %v", w.what, tags, rec.Tags())
	}
	if rec.Version != dnsid.DefaultPublishProfile {
		return fmt.Errorf("%s returned a record with v %q, want %q", w.what, rec.Version, dnsid.DefaultPublishProfile)
	}
	for _, tag := range []struct{ name, field, got string }{
		{"gi", "governance_id", rec.GovernanceID},
		{"ek", "ek_url", rec.EntityKeyURI},
		{"ku", "ku_url", rec.KeyURI},
		{"su", "status_url", rec.StatusURI},
		{"lr", "log_ref", rec.LogRef},
	} {
		want, _ := w.publication[tag.field].(string)
		if want == "" {
			return fmt.Errorf("the status published no publication_config.%s to check %s against", tag.field, tag.name)
		}
		if tag.got != want {
			return fmt.Errorf("%s returned a record with %s %q, want the published publication_config.%s %q", w.what, tag.name, tag.got, tag.field, want)
		}
	}
	if rec.Capabilities != "" {
		return fmt.Errorf("%s returned a record with cu %q, want none: the runner registered no capabilities URL", w.what, rec.Capabilities)
	}
	return nil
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

// stringMap reads a JSON object of strings, nil when v is not one.
func stringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		s, ok := v.(string)
		if !ok {
			return nil
		}
		out[k] = s
	}
	return out
}
