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

package conformance_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEntityKeyPasses checks the passing shape of the entity key
// scenario and that the runner fetched where the status pointed: the
// entity key path on the entity's host, sent as the Host header to the
// base URL.
func TestEntityKeyPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), "@entity-key")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
	assert.Contains(t, stub.hosts, stubEntity, "the request went to the entity's host")
}

// TestEntityKeyFails gives the registry one wrong answer at a time and
// checks the run fails with a detail naming the fault.
func TestEntityKeyFails(t *testing.T) {
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"no ek_url":        {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, `"ek_url":"`+entityKeyURL+`",`, ``)}}, "no publication_config.ek_url"},
		"no governance_id": {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, `,"governance_id":"`+stubEntity+`"`, ``)}}, "no publication_config.governance_id"},
		"ek_url outside the entity": {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, entityKeyURL, "https://other.test"+entityKeyPath)}},
			`is on host "other.test", want the governance_id "example.test" or a name under it`},
		"ek_url on the entity's parent": {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, entityKeyURL, "https://test"+entityKeyPath)}},
			`is on host "test", want the governance_id "example.test" or a name under it`},
		"document missing":                      {stubRegistrar{entityJWKS: answer{http.StatusNotFound, notFound}}, "returned HTTP 404 not_found: no agent at this name, want 200"},
		"not served on the entity's host":       {stubRegistrar{entityHosts: []string{"registry.test"}}, "GET " + entityKeyURL + " returned HTTP 404 with no error code in the body, want 200"},
		"no keys":                               {stubRegistrar{entityJWKS: answer{http.StatusOK, `{"keys":[]}`}}, "0 signing keys, want exactly one"},
		"two keys":                              {stubRegistrar{entityJWKS: answer{http.StatusOK, `{"keys":[` + fixture(t, "ed25519-a") + `,` + fixture(t, "ed25519-b") + `]}`}}, "2 signing keys, want exactly one"},
		"no kid":                                {stubRegistrar{entityJWKS: answer{http.StatusOK, `{"keys":[` + fixture(t, "ed25519-bare") + `]}`}}, "a key with no kid"},
		"the operational key as the entity key": {stubRegistrar{entityIsAgent: true}, "returned the agent's operational key"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), "@entity-key")
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, "1 scenarios (1 failed)")
		})
	}
}

// TestEntityKeyNamesTheRequest checks that a failure names the request
// by the document's URL.
func TestEntityKeyNamesTheRequest(t *testing.T) {
	stub := &stubRegistrar{entityJWKS: answer{http.StatusOK, `{"keys":[]}`}}
	_, out := runCore(t, stub.target(t), "@entity-key")
	assert.Contains(t, out, entityKeyURL+" returned 0 signing keys, want exactly one")
}

// record is the stub's _dnsid record for its one agent: the values its
// status publishes, built with dnsid-go as a registry builds one.
type record struct {
	rec *dnsid.TXTRecord
	kid string
}

// stubRecord builds the stub's record, signed by nothing yet, with the
// ed25519-a fixture's thumbprint as the signing kid, since that is the
// entity key the stub serves.
func stubRecord(t *testing.T) record {
	t.Helper()
	var key struct {
		Kid string `json:"kid"`
	}
	require.NoError(t, json.Unmarshal([]byte(fixture(t, "ed25519-a")), &key))
	return record{kid: key.Kid, rec: &dnsid.TXTRecord{
		Version:      dnsid.DefaultPublishProfile,
		GovernanceID: stubEntity,
		EntityKeyURI: entityKeyURL,
		KeyURI:       jwksURL,
		StatusURI:    statusURL,
		LogRef:       logRef,
	}}
}

// canonicalAnswer is the record route's passing answer.
func (r record) canonicalAnswer() string {
	body, _ := json.Marshal(map[string]any{
		"fqdn": stubFQDN, "signingKid": r.kid, "canonicalContent": string(r.rec.CanonicalContent()), "tags": dnsid.Tags(r.rec),
	})
	return string(body)
}

// signedTXT is the record signed by priv as one TXT value, as the
// registry publishes it.
func (r record) signedTXT(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	sig := ed25519.Sign(priv, r.rec.CanonicalContent())
	return r.withSignature(t, base64.RawURLEncoding.EncodeToString(sig))
}

// withSignature is the record as one TXT value with sg as given.
func (r record) withSignature(t *testing.T, sg string) string {
	t.Helper()
	value, err := r.rec.WithSignature(sg).MarshalTXT()
	require.NoError(t, err)
	return value
}

// fixturePrivate returns the Ed25519 private key a private fixture holds
// in d.
func fixturePrivate(t *testing.T, name string) ed25519.PrivateKey {
	t.Helper()
	var key struct {
		D string `json:"d"`
	}
	require.NoError(t, json.Unmarshal([]byte(fixture(t, name)), &key))
	seed, err := base64.RawURLEncoding.DecodeString(key.D)
	require.NoError(t, err)
	require.Len(t, seed, ed25519.SeedSize)
	return ed25519.NewKeyFromSeed(seed)
}

// TestCanonicalRecordPasses checks the passing shape of the record
// scenario: the runner learned the entity key first and then posted the
// kid it serves.
func TestCanonicalRecordPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), "@canonical-record")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
	assert.Contains(t, stub.hosts, stubEntity, "the entity key was fetched on the entity's host")
}

// TestCanonicalRecordFails gives the registry one wrong record answer at
// a time and checks the run fails with a detail naming the fault.
func TestCanonicalRecordFails(t *testing.T) {
	passing := stubRecord(t).canonicalAnswer()
	otherKid := stubRecord(t)
	otherKid.kid = "not-the-entity-key"
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"not implemented":          {stubRegistrar{record: answer{http.StatusNotImplemented, `{"error":"not_implemented","message":"no"}`}}, "returned HTTP 501 not_implemented: no, want 200"},
		"other fqdn":               {stubRegistrar{record: answer{http.StatusOK, replace(passing, `"fqdn":"`+stubFQDN+`"`, `"fqdn":"other.agents.test"`)}}, `returned fqdn "other.agents.test", want "` + stubFQDN + `" as registered`},
		"no canonicalContent":      {stubRegistrar{record: answer{http.StatusOK, replace(passing, `"canonicalContent":"`, `"canonical":"`)}}, "returned no canonicalContent"},
		"canonical does not parse": {stubRegistrar{record: answer{http.StatusOK, replace(passing, `"canonicalContent":"`, `"canonicalContent":"nonsense;`)}}, "returned canonicalContent that dnsid-go does not parse"},
		"canonical already signed": {stubRegistrar{record: answer{http.StatusOK, replace(passing, `"canonicalContent":"`, `"canonicalContent":"sg=AAAA;`)}}, "returned canonicalContent that dnsid-go does not parse"},
		"signingKid not the entity key's": {stubRegistrar{record: answer{http.StatusOK, otherKid.canonicalAnswer()}},
			`returned signingKid "not-the-entity-key", want the entity key's`},
		"no tags":                  {stubRegistrar{record: answer{http.StatusOK, replace(passing, `"tags":{`, `"tag":{`)}}, "returned no tags"},
		"tags not the canonical's": {stubRegistrar{record: answer{http.StatusOK, replace(passing, `"tags":{`, `"tags":{"fl":"x",`)}}, "want the canonical content's"},
		"lr not as published":      {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, logRef, "c2sp-tlog:https://other.test/tlog")}}, `want the published publication_config.log_ref "c2sp-tlog:https://other.test/tlog"`},
		"su not as published":      {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, statusURL, "https://other.test/status")}}, `want the published publication_config.status_url "https://other.test/status"`},
		"no status_url published":  {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, `"status_url":"`+statusURL+`",`, ``)}}, "the status published no publication_config.status_url to check su against"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), "@canonical-record")
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, "1 scenarios (1 failed)")
		})
	}
}
