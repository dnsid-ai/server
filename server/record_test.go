package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
	"github.com/dnsid-ai/server/testkeys"
)

const recordFQDN = "abababababababab.agents.example.test"

// updateCounter is the memory provider counting its publishes, so a
// test can see the signature route republish.
type updateCounter struct {
	*dnsmemory.Provider
	publishes int
}

func (p *updateCounter) Publish(ctx context.Context, zone, fqdn string, records []registry.Record) error {
	p.publishes++
	return p.Provider.Publish(ctx, zone, fqdn, records)
}

// recordServer is a server over a registry with the fixture entity key,
// a counting provider and one agent registered with a
// capabilities URL. The store comes back so a test can put the agent in
// another state.
func recordServer(t *testing.T) (http.Handler, *registry.Registry, *sqlite.Store, *updateCounter) {
	t.Helper()
	store, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	provider := &updateCounter{Provider: dnsmemory.New("agents.example.test")}
	r, err := newWithDefaults(t, store, registry.Options{
		Zone: "agents.example.test", Entity: "example.test", ExternalURL: "https://registry.example.test",
		Signer: fixtureSigner(t), Rand: strings.NewReader(strings.Repeat("\xab", 1024)),
		DNSProvider: provider,
	})
	require.NoError(t, err)
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	// The agent's key is the ed25519-b fixture, since the entity key is ed25519-a.
	resp := create(t, h, `{"managed":true,"public_key":`+string(testkeys.JWK(t, "ed25519-b"))+`,"capabilities_url":"https://alice.example.test/caps"}`)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	return h, r, store, provider
}

// post sends body to the route of the agent named fqdn and returns the
// response, checked against the document by serve.
func post(t *testing.T, h http.Handler, fqdn, route, body string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/"+fqdn+"/"+route, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return serve(t, h, req)
}

// TestGetIdentityRecord is the done-when check of the record route: 200
// with the agent's fqdn, the entity key's kid, canonical content a
// client parses and the record's tags, with no expiresAt.
func TestGetIdentityRecord(t *testing.T) {
	h, r, _, _ := recordServer(t)
	kid := testkeys.Thumbprint(t, "ed25519-a")
	require.Equal(t, kid, r.SigningKID())

	resp := post(t, h, recordFQDN, "record", `{"signingKid":"`+kid+`"}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.Equal(t, recordFQDN, body["fqdn"])
	assert.Equal(t, kid, body["signingKid"])
	assert.NotContains(t, body, "expiresAt", "this registry's records do not expire")

	canonical, _ := body["canonicalContent"].(string)
	rec, err := dnsid.ParseUnsignedCanonical(canonical)
	require.NoError(t, err)
	assert.Equal(t, string(r.Record(mustAgent(t, r, recordFQDN)).CanonicalContent()), canonical)
	tags, _ := body["tags"].(map[string]any)
	assert.Len(t, tags, len(dnsid.Tags(rec)))
	for name, want := range dnsid.Tags(rec) {
		assert.Equal(t, want, tags[name], name)
	}
	assert.Equal(t, "https://alice.example.test/caps", tags["cu"])
	assert.Equal(t, "example.test", tags["gi"])
	assert.NotContains(t, tags, "sg")
}

// TestSubmitSignature checks the signature route: 202, status
// publishing, the TXT record at _dnsid.<fqdn>. with the registry's TTL
// whose value verifies against the entity key and the address record
// beside it, republished through the provider and the same on a second
// call whatever the body's signature says.
func TestSubmitSignature(t *testing.T) {
	h, r, _, provider := recordServer(t)
	resp := post(t, h, recordFQDN, "signature", `{"signature":"placeholder"}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	var body generated.SignatureResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.Equal(t, recordFQDN, body.Fqdn)
	assert.Equal(t, generated.PublicationStatusPublishing, body.Status)
	require.NotNil(t, body.Message)
	assert.Contains(t, *body.Message, "published")
	assert.Nil(t, body.ZoneFile, "a managed agent gets no zone file")
	assert.Equal(t, 2, provider.publishes, "the route republished")
	require.Len(t, body.Records, 2)
	assert.Equal(t, generated.DNSRecord{Name: recordFQDN + ".", Type: "CNAME", Ttl: registry.RecordTTL, Value: "registry.example.test."}, body.Records[1], "the name resolves to the external URL's host")
	record := body.Records[0]
	assert.Equal(t, "_dnsid."+recordFQDN+".", record.Name)
	assert.Equal(t, "TXT", record.Type)
	assert.Equal(t, registry.RecordTTL, record.Ttl)
	assert.Equal(t, record.Value, provider.Lookup("_dnsid." + recordFQDN)[0].Value, "the answer is what the provider holds")

	rec, err := dnsid.ParseTXTRecord(record.Value)
	require.NoError(t, err)
	require.NoError(t, rec.Validate(recordFQDN))
	assert.Equal(t, string(r.Record(mustAgent(t, r, recordFQDN)).CanonicalContent()), string(rec.CanonicalContent()))
	sig, err := base64.RawURLEncoding.DecodeString(rec.Signature)
	require.NoError(t, err)
	assert.True(t, ed25519.Verify(testkeys.Public(t, "ed25519-a"), rec.CanonicalContent(), sig))

	again := post(t, h, recordFQDN, "signature", `{"signature":""}`)
	defer again.Body.Close()
	require.Equal(t, http.StatusAccepted, again.StatusCode)
	var second generated.SignatureResponse
	require.NoError(t, json.NewDecoder(again.Body).Decode(&second))
	assert.Equal(t, body.Records, second.Records, "the route is idempotent")
	assert.Equal(t, 3, provider.publishes, "and republished again")
}

// TestRecordRoutesRefuse checks each refusal of the two routes in the
// error shape: an unknown name, a body the document refuses, a signing
// kid that is empty or not the entity key's, and an agent in a terminal
// state.
func TestRecordRoutesRefuse(t *testing.T) {
	kid := testkeys.Thumbprint(t, "ed25519-a")
	cases := map[string]struct {
		fqdn, route, body string
		state             dnsidlog.AgentState
		status            int
		code              string
	}{
		"record for an unknown name":          {"nobody.agents.example.test", "record", `{"signingKid":"` + kid + `"}`, "", http.StatusNotFound, "not_found"},
		"record for a non-name":               {"not%20a%20name", "record", `{"signingKid":"` + kid + `"}`, "", http.StatusNotFound, "not_found"},
		"signature for an unknown name":       {"nobody.agents.example.test", "signature", `{"signature":""}`, "", http.StatusNotFound, "not_found"},
		"record without a body":               {recordFQDN, "record", ``, "", http.StatusBadRequest, "bad_request"},
		"record with no signingKid":           {recordFQDN, "record", `{}`, "", http.StatusBadRequest, "bad_request"},
		"record with a kid of the wrong type": {recordFQDN, "record", `{"signingKid":1}`, "", http.StatusBadRequest, "bad_request"},
		"signature without a body":            {recordFQDN, "signature", ``, "", http.StatusBadRequest, "bad_request"},
		"signature with no signature":         {recordFQDN, "signature", `{}`, "", http.StatusBadRequest, "bad_request"},
		"record with an empty kid":            {recordFQDN, "record", `{"signingKid":""}`, "", http.StatusUnprocessableEntity, "signing_kid_empty"},
		"record naming the operational key":   {recordFQDN, "record", `{"signingKid":"` + testkeys.Thumbprint(t, "ed25519-b") + `"}`, "", http.StatusUnprocessableEntity, "signing_kid_mismatch"},
		"record for a retired agent":          {recordFQDN, "record", `{"signingKid":"` + kid + `"}`, dnsidlog.AgentStateRetired, http.StatusConflict, "wrong_state"},
		"record for a revoked agent":          {recordFQDN, "record", `{"signingKid":"` + kid + `"}`, dnsidlog.AgentStateRevoked, http.StatusConflict, "wrong_state"},
		"signature for a retired agent":       {recordFQDN, "signature", `{"signature":""}`, dnsidlog.AgentStateRetired, http.StatusConflict, "wrong_state"},
		"signature for a revoked agent":       {recordFQDN, "signature", `{"signature":""}`, dnsidlog.AgentStateRevoked, http.StatusConflict, "wrong_state"},
		"record for an active agent":          {recordFQDN, "record", `{"signingKid":"` + kid + `"}`, dnsidlog.AgentStateActive, http.StatusOK, ""},
		"signature for an active agent":       {recordFQDN, "signature", `{"signature":""}`, dnsidlog.AgentStateActive, http.StatusAccepted, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h, r, store, _ := recordServer(t)
			if tc.state != "" {
				putInState(t, r, store, recordFQDN, tc.state)
			}
			resp := post(t, h, tc.fqdn, tc.route, tc.body)
			defer resp.Body.Close()
			require.Equal(t, tc.status, resp.StatusCode)
			if tc.code == "" {
				return
			}
			body := decodeError(t, resp)
			assert.Equal(t, tc.code, body.Error)
			assert.NotEmpty(t, body.Message)
		})
	}
}

// TestRecordRoutesNeedAPrincipal checks that both routes are behind the
// authenticator.
func TestRecordRoutesNeedAPrincipal(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Registry: r})
	for _, route := range []string{"record", "signature"} {
		resp := post(t, h, recordFQDN, route, `{}`)
		resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, route)
	}
}

// TestRecordRoutesWithoutRegistry checks that a server built without a
// registry answers both routes 500.
func TestRecordRoutesWithoutRegistry(t *testing.T) {
	h := New(Deps{Authenticator: Anonymous{}})
	for route, body := range map[string]string{"record": `{"signingKid":"k"}`, "signature": `{"signature":""}`} {
		resp := post(t, h, recordFQDN, route, body)
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		assert.Equalf(t, http.StatusInternalServerError, resp.StatusCode, "%s: %s", route, raw)
	}
}

func mustAgent(t *testing.T, r *registry.Registry, fqdn string) *registry.Agent {
	t.Helper()
	agent, err := r.Get(context.Background(), fqdn)
	require.NoError(t, err)
	return agent
}

// putInState moves the stored agent to state through the transition
// table, ACTIVE first for a terminal state.
func putInState(t *testing.T, r *registry.Registry, store *sqlite.Store, fqdn string, state dnsidlog.AgentState) {
	t.Helper()
	agent := mustAgent(t, r, fqdn)
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t0))
	switch state {
	case dnsidlog.AgentStateActive:
	case dnsidlog.AgentStateRevoked:
		require.NoError(t, agent.Revoke("keyCompromise", t0))
	default:
		require.NoError(t, agent.Transition(state, t0))
	}
	require.NoError(t, store.UpdateAgent(context.Background(), agent))
}
