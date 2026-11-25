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

package registry

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// RecordTTL is the TTL, in seconds, of the _dnsid TXT record this
// registry publishes: five minutes, which bounds how long a resolver
// serves a record the registry has since changed or withdrawn.
const RecordTTL = 300

// RecordName is the owner name of an agent's _dnsid record, absolute:
// "_dnsid.<fqdn>.".
func RecordName(fqdn string) string {
	return "_dnsid." + fqdn + "."
}

// Record returns agent's _dnsid record, unsigned: the current publish
// profile and the values Publication derives, with cu when the agent
// has a capabilities URL and nothing else. Its CanonicalContent is what
// the entity key signs.
func (r *Registry) Record(agent *Agent) *dnsid.TXTRecord {
	pub := r.Publication(agent)
	return &dnsid.TXTRecord{
		Version:      dnsid.DefaultPublishProfile,
		GovernanceID: pub.GovernanceID,
		EntityKeyURI: pub.EntityKeyURL,
		KeyURI:       pub.OperationalKeyURL,
		LogRef:       pub.LogRef,
		StatusURI:    pub.StatusURL,
		Capabilities: pub.CapabilitiesURL,
	}
}

// SignedRecord returns the TXT value of agent's record, signed by the
// entity key: Record with sg set to the bare Ed25519 signature over its
// canonical content, base64url without padding, as dnsid-go verifies
// a record of the current profile. Every call for the same agent returns
// the same value, since the record is a function of the agent and the
// configuration, and an error means the signer failed or signed with
// something other than an Ed25519 signature.
func (r *Registry) SignedRecord(agent *Agent) (string, error) {
	rec := r.Record(agent)
	sig, err := r.signer.Sign(rec.CanonicalContent())
	if err != nil {
		return "", fmt.Errorf("registry: signing the record for %s: %w", agent.FQDN, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("registry: signing the record for %s: %d-byte signature, want %d", agent.FQDN, len(sig), ed25519.SignatureSize)
	}
	value, err := rec.WithSignature(base64.RawURLEncoding.EncodeToString(sig)).MarshalTXT()
	if err != nil {
		return "", fmt.Errorf("registry: record for %s: %w", agent.FQDN, err)
	}
	return value, nil
}
