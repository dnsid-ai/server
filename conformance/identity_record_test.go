package conformance_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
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

// signedAnswer is the signature route's passing answer: the record
// signed by the ed25519-a fixture's private key, as the registry signs
// it, in one TXT record.
func (r record) signedAnswer(t *testing.T) string {
	t.Helper()
	return r.signedAnswerWith(t, fixturePrivate(t, "ed25519-a-private"))
}

// signedAnswerWith is signedAnswer with the signing key the test chooses.
func (r record) signedAnswerWith(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	return signatureAnswer(r.signedTXT(t, priv))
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

// signatureAnswer is the signature route's answer carrying the TXT
// record with the given value and the stub's address record beside it.
func signatureAnswer(value string) string {
	body, _ := json.Marshal(map[string]any{
		"fqdn": stubFQDN, "status": "publishing", "message": "the registry published the records",
		"records": []map[string]any{
			{"name": "_dnsid." + stubFQDN + ".", "type": "TXT", "ttl": 300, "value": value},
			{"name": stubFQDN + ".", "type": "A", "ttl": 300, "value": "192.0.2.10"},
		},
	})
	return string(body)
}

// addressRecord is the stub's address record as signatureAnswer encodes
// it, for a test that changes or drops it.
const addressRecord = `,{"name":"` + stubFQDN + `.","ttl":300,"type":"A","value":"192.0.2.10"}`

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

// TestSignRecordPasses checks the passing shape of the signature
// scenario.
func TestSignRecordPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), "@sign-record")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
}

// TestSignRecordFails gives the registry one wrong signature answer at
// a time and checks the run fails with a detail naming the fault.
func TestSignRecordFails(t *testing.T) {
	rec := stubRecord(t)
	passing := rec.signedAnswer(t)
	oneRecord := `"records":[{`
	require.Contains(t, passing, oneRecord)
	twoRecords := strings.Replace(passing, `"records":[`, `"records":[{"name":"_dnsid.`+stubFQDN+`.","type":"TXT","ttl":300,"value":"v=dnsid-draft-01"},`, 1)
	otherKey := rec.signedAnswerWith(t, fixturePrivate(t, "rfc8037-private"))
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"not implemented":  {stubRegistrar{signature: answer{http.StatusNotImplemented, `{"error":"not_implemented","message":"no"}`}}, "returned HTTP 501 not_implemented: no, want 202"},
		"answered 200":     {stubRegistrar{signature: answer{http.StatusOK, passing}}, "returned HTTP 200 with no error code in the body, want 202"},
		"other fqdn":       {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"fqdn":"`+stubFQDN+`"`, `"fqdn":"other.agents.test"`)}}, `returned fqdn "other.agents.test"`},
		"wrong status":     {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"status":"publishing"`, `"status":"ready_for_publication"`)}}, `returned status "ready_for_publication", want "publishing"`},
		"no records":       {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, oneRecord, `"records":[],"x":[{`)}}, "returned no records"},
		"two records":      {stubRegistrar{signature: answer{http.StatusAccepted, twoRecords}}, `returned 2 records named "_dnsid.` + stubFQDN + `.", want exactly one`},
		"txt record alone": {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, addressRecord, ``)}}, ""},
		"wrong name":       {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"name":"_dnsid.`+stubFQDN+`."`, `"name":"_dnsid.`+stubFQDN+`"`)}}, `returned 0 records named "_dnsid.` + stubFQDN + `.", want exactly one`},
		"wrong type":       {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"type":"TXT"`, `"type":"CNAME"`)}}, `returned a record of type "CNAME", want TXT`},
		"zero ttl":         {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"ttl":300`, `"ttl":0`)}}, "returned a record with ttl 0, want a positive integer"},
		"value not parsed": {stubRegistrar{signature: answer{http.StatusAccepted, signatureAnswer("nonsense")}}, "returned a record value that dnsid-go does not parse"},
		"value unsigned":   {stubRegistrar{signature: answer{http.StatusAccepted, signatureAnswer(string(rec.rec.CanonicalContent()))}}, "returned a record value that dnsid-go does not parse"},
		"other content":    {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, "gi=example.test", "gi=other.test")}}, "returned a record that does not validate for " + stubFQDN},
		"wrong key":        {stubRegistrar{signature: answer{http.StatusAccepted, otherKey}}, "returned a signature that does not verify against the entity key"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), "@sign-record")
			if tc.detail == "" {
				assert.Equalf(t, 0, status, "report:\n%s", out)
				assert.Contains(t, out, "1 scenarios (1 passed)")
				return
			}
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, "1 scenarios (1 failed)")
		})
	}
}

// TestRepublishRecordPasses checks the passing shape of the republish
// scenario: the status says the records are published, and the
// signature route was called twice and answered the same records.
func TestRepublishRecordPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), "@republish-record")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
	assert.Equal(t, 2, stub.signatures, "the signature route was asked twice")

	t.Run("the TXT record alone", func(t *testing.T) {
		stub := &stubRegistrar{signature: answer{http.StatusAccepted, replace(stubRecord(t).signedAnswer(t), addressRecord, ``)}}
		status, out := runCore(t, stub.target(t), "@republish-record")
		assert.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "1 scenarios (1 passed)")
	})
	for name, value := range map[string]string{
		"an AAAA record": `{"name":"` + stubFQDN + `.","ttl":300,"type":"AAAA","value":"2001:db8::10"}`,
		"a CNAME record": `{"name":"` + stubFQDN + `.","ttl":300,"type":"CNAME","value":"ingress.example.test."}`,
		"a record first": `{"name":"` + stubFQDN + `.","ttl":300,"type":"A","value":"192.0.2.10"},{"name":"_dnsid.` + stubFQDN + `.","ttl":300,"type":"TXT","value":"v=dnsid-draft-01"}`,
	} {
		t.Run(name, func(t *testing.T) {
			passing := stubRecord(t).signedAnswer(t)
			body := replace(passing, addressRecord[1:], value)
			if name == "a record first" {
				// The address record ahead of the TXT record: the order is
				// the registry's; the TXT record is found by name.
				body = replace(replace(passing, addressRecord, ``), `"records":[`, `"records":[`+value[:strings.Index(value, `},{`)+1]+`,`)
			}
			stub := &stubRegistrar{signature: answer{http.StatusAccepted, body}}
			status, out := runCore(t, stub.target(t), "@republish-record")
			assert.Equalf(t, 0, status, "report:\n%s", out)
		})
	}
}

// TestRepublishRecordFails gives the registry one wrong answer at a time
// and checks the run fails with a detail naming the fault.
func TestRepublishRecordFails(t *testing.T) {
	rec := stubRecord(t)
	passing := rec.signedAnswer(t)
	otherKey := rec.signedAnswerWith(t, fixturePrivate(t, "rfc8037-private"))
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"dns_published false":                   {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, `"dns_published":true`, `"dns_published":false`)}}, `returned dns_published "false", want "true"`},
		"dns_published missing":                 {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, `"dns_published":true,`, ``)}}, "returned no dns_published"},
		"second signature refused":              {stubRegistrar{signatureAgain: answer{http.StatusConflict, `{"error":"wrong_state","message":"withdrawn"}`}}, "returned HTTP 409 wrong_state: withdrawn, want 202"},
		"differing records":                     {stubRegistrar{signatureAgain: answer{http.StatusAccepted, otherKey}}, "returned records that differ from the earlier answer's"},
		"no records":                            {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"records":[{`, `"records":[],"x":[{`)}}, "returned no records"},
		"a record at another name":              {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"name":"`+stubFQDN+`."`, `"name":"other.`+stubZone+`."`)}}, `returned a record named "other.` + stubZone + `.", want only`},
		"an address record of another type":     {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"type":"A"`, `"type":"MX"`)}}, `returned a record of type "MX" at "` + stubFQDN + `.", want A, AAAA or CNAME`},
		"an A record that is not an address":    {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"value":"192.0.2.10"`, `"value":"2001:db8::10"`)}}, `returned an A record with value "2001:db8::10", want an IPv4 address`},
		"an AAAA record that is not an address": {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"type":"A","value":"192.0.2.10"`, `"type":"AAAA","value":"192.0.2.10"`)}}, `returned an AAAA record with value "192.0.2.10", want an IPv6 address`},
		"a CNAME that is not absolute":          {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"type":"A","value":"192.0.2.10"`, `"type":"CNAME","value":"ingress.example.test"`)}}, `returned a CNAME record with value "ingress.example.test", want an absolute name`},
		"an address record without a ttl":       {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"ttl":300,"type":"A"`, `"ttl":0,"type":"A"`)}}, "returned a record with ttl 0, want a positive integer"},
		"two address records":                   {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, addressRecord, addressRecord+addressRecord)}}, "returned 2 address records"},
		"no TXT record":                         {stubRegistrar{signature: answer{http.StatusAccepted, replace(passing, `"name":"_dnsid.`+stubFQDN+`."`, `"name":"`+stubFQDN+`."`)}}, `returned a record of type "TXT" at "` + stubFQDN + `.", want A, AAAA or CNAME`},
		"wrong key":                             {stubRegistrar{signature: answer{http.StatusAccepted, otherKey}}, "returned a signature that does not verify against the entity key"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), "@republish-record")
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, "1 scenarios (1 failed)")
		})
	}
}
