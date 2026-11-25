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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

// runTLogWrite is runCore for the tlog-write suite.
func runTLogWrite(t *testing.T, target conformance.Target, tags string) (int, string) {
	t.Helper()
	return runSuite(t, target, conformance.SuiteTLogWrite, tags, "pretty")
}

// issuanceTags selects every tlog-write scenario.
const issuanceTags = "@tlog-issuance,@tlog-issuance-acknowledged,@tlog-issuance-prepare,@tlog-issuance-replay,@tlog-issuance-tampered,@tlog-issuance-not-an-entry,@tlog-issuance-not-prepared"

// TestIssuancePasses checks the passing shape of the seven tlog-write
// scenarios and that the runner played the agent: it submitted the bytes
// its registration carried with its countersignature and nothing else changed, and
// the stub's log, a fresh stream per registration, took the entry once.
func TestIssuancePasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runTLogWrite(t, stub.target(t), issuanceTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "7 scenarios (7 passed)")

	assert.Empty(t, stub.tlog.entries, "the last scenario's agent appended nothing")

	stub = &stubRegistrar{}
	status, out = runTLogWrite(t, stub.target(t), "@tlog-issuance")
	require.Equalf(t, 0, status, "report:\n%s", out)
	require.Len(t, stub.tlog.entries, 1)
	client, err := c2sptlog.New(logRef)
	require.NoError(t, err)
	prepared, err := client.ParsePreparedEvent(stub.tlog.entries[0])
	require.NoError(t, err)
	event, err := prepared.Event()
	require.NoError(t, err)
	assert.Equal(t, stubFQDN, event.Domain)
	assert.NotEmpty(t, event.InitialEntitySignature, "the entity's signature stayed")
	assert.NotEmpty(t, event.InitialOperationalSignature, "the agent countersigned")

	t.Run("the status-service scenario sees the agent active", func(t *testing.T) {
		stub := &stubRegistrar{}
		status, out := runCore(t, stub.target(t), "@status-service-active")
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "1 scenarios (1 passed)")
		assert.True(t, stub.activated)
	})
}

// TestIssuanceFails gives the registry one wrong answer at a time and
// checks the run fails with a detail naming the fault, while the
// scenarios that do not read that answer still pass.
func TestIssuanceFails(t *testing.T) {
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
		passed int
	}{
		"prepare not implemented":       {stubRegistrar{prepare: answer{http.StatusNotImplemented, `{"error":"not_implemented","message":"no"}`}}, "returned HTTP 501 not_implemented: no, want 200", 6},
		"prepare answers 201":           {stubRegistrar{prepare: answer{http.StatusCreated, `{}`}}, "returned HTTP 201 with no error code in the body, want 200", 6},
		"registration carries no entry": {stubRegistrar{noEntry: true}, "POST /api/v1/agent returned no issuance_entry", 1},
		"entry not base64":              {stubRegistrar{carried: "%%%"}, "returned an issuance_entry that is not base64", 1},
		"entry not an entry":            {stubRegistrar{carried: base64.StdEncoding.EncodeToString([]byte(`{"kind":"other"}`))}, "returned a body dnsid-go does not accept as a prepared entry", 1},
		"entry not json":                {stubRegistrar{carried: base64.StdEncoding.EncodeToString([]byte(`entry`))}, "returned a body dnsid-go does not accept as a prepared entry", 1},
		"entry not at the registration": {stubRegistrar{entryAt: stubCreatedAt.Add(time.Hour)},
			"returned an entry timestamped 2026-10-14T13:00:00Z, want the registration time 2026-10-14T12:00:00Z", 1},
		"log reference not as published": {stubRegistrar{otherLogRef: true},
			`returned an entry naming lr "c2sp-tlog:public:https://other.test/log#` + stubStream + `", want the published publication_config.log_ref "` + logRef + `"`, 0},
		"entry for another agent":       {stubRegistrar{prepareFor: "other." + stubZone}, `returned an entry for "other.` + stubZone + `", want the agent "` + stubFQDN + `"`, 1},
		"events not implemented":        {stubRegistrar{events: answer{http.StatusNotImplemented, `{"error":"not_implemented","message":"no"}`}}, "returned HTTP 501 not_implemented: no, want 202", 0},
		"events wrong state":            {stubRegistrar{events: answer{http.StatusAccepted, `{"state":"pending","entry_hash":"x"}`}}, `returned state "pending", want "submitting"`, 0},
		"events not json":               {stubRegistrar{events: answer{http.StatusAccepted, `accepted`}}, "body is not the expected JSON", 0},
		"events answers 201 accepted":   {stubRegistrar{events: answer{http.StatusCreated, `{"state":"accepted","entry_hash":"x","index":0}`}}, "returned HTTP 201 with no error code in the body, want 202", 0},
		"replay answers another result": {stubRegistrar{replayDiffers: true}, `" as before`, 5},
		"replay appends again":          {stubRegistrar{replayAppends: true}, "holds 2 ISSUANCE entries for " + stubFQDN + " in its stream, want exactly one", 5},
		"status stays provisioning":     {stubRegistrar{active: answer{http.StatusOK, provisioning}}, "still returned chain_head.type <nil> after 200ms, want ISSUANCE", 4},
		"tampered entry accepted":       {stubRegistrar{acceptTampered: true}, "returned HTTP 202, want 422", 5},
		"not an entry under another code": {stubRegistrar{invalidEntry: `{"error":"TLOG_INVALID_ENTRY","message":"not an entry"}`},
			`returned error code "TLOG_INVALID_ENTRY", want "invalid_entry"`, 6},
	}
	conformance.SetHeadWithin(t, 200*time.Millisecond)
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runTLogWrite(t, tc.stub.target(t), issuanceTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, tally(7, tc.passed))
		})
	}
}

// logIssuanceTag selects the spec scenario.
const logIssuanceTag = "@log-issuance-entry"

// TestLogIssuanceEntryPasses checks the passing shape of
// log-issuance-entry: the stub's log holds the agent's ISSUANCE entry
// under the keys its ku and ek documents serve, read through the API's
// host, and the API was never asked anything.
func TestLogIssuanceEntryPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runSpec(t, specTarget(t, stub, signedRecord(t)), logIssuanceTag)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
	assert.Contains(t, stub.hosts, "registry.test", "the log was read where the record points")
	assert.Contains(t, stub.hosts, stubFQDN, "ku fetched on the agent's name")
	assert.Contains(t, stub.hosts, stubEntity, "ek fetched on the entity's name")
	assert.Empty(t, stub.bodies, "the spec scenario registers nothing")
}

// TestLogIssuanceEntryFails gives the log one wrong entry or the
// registry one wrong document at a time and checks the run fails with a
// detail naming the fault.
func TestLogIssuanceEntryFails(t *testing.T) {
	operational, entity := keyProvider(t, "rfc8037-private"), keyProvider(t, "ed25519-a-private")
	entry := func(t *testing.T, lr, domain, governance string) []byte {
		t.Helper()
		e, err := issuanceEntry(t, lr, domain, governance, stubCreatedAt, operational.JWK(), entity, operational)
		require.NoError(t, err)
		return e
	}
	good := entry(t, logRef, stubFQDN, stubEntity)
	notCountersigned, err := issuanceEntry(t, logRef, stubFQDN, stubEntity, stubCreatedAt, operational.JWK(), entity, nil)
	require.NoError(t, err)
	otherKey, err := issuanceEntry(t, logRef, stubFQDN, stubEntity, stubCreatedAt, keyProvider(t, "ed25519-a-private").JWK(), keyProvider(t, "rfc8037-private"), keyProvider(t, "ed25519-a-private"))
	require.NoError(t, err)
	var rfc8037 map[string]any
	require.NoError(t, json.Unmarshal(mustJSON(t, operational.JWK()), &rfc8037))
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"no entry":                {stubRegistrar{tlog: &stubTLog{}}, "holds no ISSUANCE entry for " + stubFQDN},
		"entry for another agent": {stubRegistrar{tlog: &stubTLog{entries: [][]byte{entry(t, logRef, "other."+stubZone, stubEntity)}}}, "holds no ISSUANCE entry for " + stubFQDN},
		"entry of another stream": {stubRegistrar{tlog: &stubTLog{entries: [][]byte{entry(t, "c2sp-tlog:public:"+stubTLogPrefix+"#b3RoZXI", stubFQDN, stubEntity)}}}, "holds no ISSUANCE entry for " + stubFQDN},
		"two entries":             {stubRegistrar{tlog: &stubTLog{entries: [][]byte{good, good}}}, "holds 2 ISSUANCE entries for " + stubFQDN + " in its stream, want exactly one"},
		"not countersigned":       {stubRegistrar{tlog: &stubTLog{entries: [][]byte{notCountersigned}}}, "is not signed by both the keys it names"},
		"another governance id":   {stubRegistrar{tlog: &stubTLog{entries: [][]byte{entry(t, logRef, stubFQDN, "other.test")}}}, `names governanceId "other.test", want the record's gi "` + stubEntity + `"`},
		"keys swapped":            {stubRegistrar{tlog: &stubTLog{entries: [][]byte{otherKey}}}, "carries an operational key with thumbprint"},
		"ku serves another key":   {stubRegistrar{jwks: answer{http.StatusOK, `{"keys":[` + fixture(t, "ed25519-b") + `]}`}}, "carries an operational key with thumbprint"},
		"ek serves another key":   {stubRegistrar{entityJWKS: answer{http.StatusOK, `{"keys":[` + fixture(t, "ed25519-b") + `]}`}}, "carries an entity key with thumbprint"},
		"ku document missing":     {stubRegistrar{jwks: answer{http.StatusNotFound, noDocument}}, "GET " + jwksURL + " returned HTTP 404 not_found: no such document on this host, want 200"},
		"root does not match":     {stubRegistrar{tlog: &stubTLog{entries: [][]byte{good}, root: merkleRoot([][]byte{[]byte("other")})}}, "could not be read for " + stubFQDN},
		"checkpoint stale":        {stubRegistrar{tlog: &stubTLog{entries: [][]byte{good}, cosignAt: staleTime()}}, "carries a witness timestamp older than ten minutes"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runSpec(t, specTarget(t, &tc.stub, signedRecord(t)), logIssuanceTag)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, "1 scenarios (1 failed)")
		})
	}
}

// mustJSON encodes v for a fixture.
func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

// staleTime is a witness timestamp older than the ten minutes dnsid-go
// allows.
func staleTime() time.Time { return time.Now().Add(-11 * time.Minute) }
