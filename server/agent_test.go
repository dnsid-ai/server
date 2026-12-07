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

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	signermemory "github.com/dnsid-ai/server/components/signer/memory"
	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
	"github.com/dnsid-ai/server/testkeys"
)

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 0, time.UTC)

// newWithDefaults is registry.New with a memory signer, a memory provider
// holding only the zone and a log on a temporary directory for whichever
// of the three opts leaves out.
func newWithDefaults(t *testing.T, store registry.Store, opts registry.Options) (*registry.Registry, error) {
	t.Helper()
	if opts.Signer == nil {
		s, err := signermemory.New()
		if err != nil {
			return nil, err
		}
		opts.Signer = s
	}
	if opts.DNSProvider == nil {
		opts.DNSProvider = dnsmemory.New(opts.Zone)
	}
	if opts.TransparencyLog == nil {
		opts.TransparencyLog = openTLog(t)
	}
	return registry.New(store, opts)
}

// newRegistry returns a registry over a memory store for the zone, with a
// fixed clock and randomness so names are known.
func newRegistry(t *testing.T, zone, entity string) (*registry.Registry, *sqlite.Store) {
	t.Helper()
	return newRegistryWithClock(t, zone, entity, func() time.Time { return t0 })
}

// newRegistryWithClock is newRegistry with the clock the test chooses, for
// a test that moves time on.
func newRegistryWithClock(t *testing.T, zone, entity string, now func() time.Time) (*registry.Registry, *sqlite.Store) {
	t.Helper()
	store, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	r, err := newWithDefaults(t, store, registry.Options{
		Zone:   zone,
		Entity: entity,
		Now:    now,
	})
	require.NoError(t, err)
	return r, store
}

// publicJWK is the operational key fixture as dnsid-go sends it.
func publicJWK(t *testing.T) json.RawMessage {
	t.Helper()
	return testkeys.JWK(t, "ed25519-a")
}

// create posts body to the create route and returns the response.
func create(t *testing.T, h http.Handler, body string, header ...string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v2/agent", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(header); i += 2 {
		if header[i] == "Host" {
			req.Host = header[i+1]
			continue
		}
		req.Header.Set(header[i], header[i+1])
	}
	return serve(t, h, req)
}

func decodeError(t *testing.T, resp *http.Response) generated.ErrorResponse {
	t.Helper()
	var body generated.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return body
}

// TestCreateAgent is the done-when check of step 2.2 on the server side:
// 201 with the agent in PROVISIONING, the agent in the store with its key,
// the answer carrying its ISSUANCE entry, and the record's URLs derived
// from the zone and the entity.
func TestCreateAgent(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	key := publicJWK(t)

	resp := create(t, h, `{"fqdn":"abababababababab.agents.example.test","display_name":"Alice's agent","public_key":`+string(key)+`,"capabilities_url":"https://alice.example.test/caps"}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var created generated.RegisteredAgent
	require.NoError(t, json.Unmarshal(raw, &created))

	const fqdn = "abababababababab.agents.example.test"
	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	assert.Equal(t, fqdn, created.Fqdn)
	assert.Equal(t, fqdn, created.FqdnDisplay)
	assert.Equal(t, agent.StreamID, created.StreamId)
	assert.Equal(t, generated.AgentStatePROVISIONING, created.State)
	assert.Equal(t, generated.DNSStateNone, created.Dns, "nothing is published before the ISSUANCE is submitted")
	assert.Nil(t, created.ChainHead)
	assert.Empty(t, created.PendingEntries)
	assert.Nil(t, created.RevocationReason)
	require.NotNil(t, created.DisplayName)
	assert.Equal(t, "Alice's agent", *created.DisplayName)

	rec := created.Record
	assert.Equal(t, "dnsid-draft-01", rec.V, "v is the specification's record version")
	assert.Equal(t, "example.test", rec.Gi)
	assert.Equal(t, "https://"+fqdn+"/.well-known/jwks.json", rec.Ku)
	assert.Equal(t, "https://example.test/.well-known/dnsid/entity.jwks", rec.Ek)
	assert.Equal(t, "https://agents.example.test/.well-known/dnsid/status/"+fqdn, rec.Su)
	assert.Equal(t, "c2sp-tlog:public:"+tlogPrefix+"#"+agent.StreamID, rec.Lr, "lr names the agent's stream")
	require.NotNil(t, rec.Cu)
	assert.Equal(t, "https://alice.example.test/caps", *rec.Cu)

	var members map[string]any
	require.NoError(t, json.Unmarshal(raw, &members))
	for _, gone := range []string{"id", "domain", "status", "status_url", "publication_config", "managed", "updated_at"} {
		assert.NotContains(t, members, gone)
	}

	assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
	storedKey, err := json.Marshal(agent.OperationalKey)
	require.NoError(t, err)
	assert.JSONEq(t, string(key), string(storedKey))
	assert.Equal(t, "Alice's agent", agent.DisplayName)
	assert.WithinDuration(t, t0, agent.CreatedAt, 0)
	prepared, err := r.PreparedIssuance(t.Context(), fqdn)
	require.NoError(t, err)
	assert.Equal(t, prepared, created.IssuanceEntry, "the answer carries the ISSUANCE entry's exact bytes")
}

// downSigner is a signer that fails while down is set, as an unreachable
// key service does after the server started.
type downSigner struct {
	registry.EntitySigner
	down *atomic.Bool
}

func (s downSigner) Sign(msg []byte) ([]byte, error) {
	if s.down.Load() {
		return nil, errors.New("key service unreachable")
	}
	return s.EntitySigner.Sign(msg)
}

// TestCreateAgentSignerDown: with the signer down, a registration answers
// 500 and stores nothing, since its ISSUANCE entry cannot be built; once
// the signer is back the same registration answers 201.
func TestCreateAgentSignerDown(t *testing.T) {
	down := new(atomic.Bool)
	r := newRegistryWithSigner(t, "agents.example.test", "example.test", "", downSigner{EntitySigner: fileSigner(t, "ed25519-c-private"), down: down})
	h := New(Deps{Authenticator: anonymous, Registry: r})
	const fqdn = "alice.agents.example.test"
	body := `{"fqdn":"` + fqdn + `","public_key":` + string(publicJWK(t)) + `}`

	down.Store(true)
	resp := create(t, h, body)
	resp.Body.Close()
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	status := getAgent(t, h, fqdn)
	status.Body.Close()
	assert.Equal(t, http.StatusNotFound, status.StatusCode, "nothing is stored")

	down.Store(false)
	resp = create(t, h, body)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
}

// TestCreateAgentOversizedIssuance checks the invalid_public_key response without storing the agent.
func TestCreateAgentOversizedIssuance(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	const fqdn = "alice.agents.example.test"
	raw := strings.TrimSpace(string(publicJWK(t)))
	key := strings.TrimSuffix(raw, "}") + `,"padding":"` + strings.Repeat("x", 1<<16) + `"}`
	resp := create(t, h, `{"fqdn":"`+fqdn+`","public_key":`+key+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	body := decodeError(t, resp)
	assert.Equal(t, "invalid_public_key", body.Error)
	assert.Contains(t, body.Message, "entry must be between 1 and 65535 bytes")
	_, err := r.Get(t.Context(), fqdn)
	require.ErrorIs(t, err, registry.ErrAgentNotFound, "nothing is stored")

	resp = create(t, h, `{"fqdn":"`+fqdn+`","public_key":`+raw+`}`)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusCreated, resp.StatusCode, "the name is free after the refused registration")
}

// TestCreateAgentJWKMember checks a fractional extension member supported by JCS.
func TestCreateAgentJWKMember(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	const fqdn = "alice.agents.example.test"
	key := strings.TrimSuffix(strings.TrimSpace(string(publicJWK(t))), "}") + `,"foo":1.5}`
	resp := create(t, h, `{"fqdn":"`+fqdn+`","public_key":`+key+`}`)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	status := getAgent(t, h, fqdn)
	status.Body.Close()
	assert.Equal(t, http.StatusOK, status.StatusCode)
}

// TestCreateAgentPublicationWithExternalURL checks that record carries
// the registry's derivation when the entity and the external URL
// are names other than the zone: the agent, the entity and the API on
// three different hosts.
func TestCreateAgentPublicationWithExternalURL(t *testing.T) {
	signer, err := signermemory.New()
	require.NoError(t, err)
	r := newRegistryWithSigner(t, "agents.example.test", "example.test", "https://registry.example.test", signer)
	h := New(Deps{Authenticator: anonymous, Registry: r})
	resp := create(t, h, `{"fqdn":"alice.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var created generated.RegisteredAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	rec := created.Record
	assert.Equal(t, "example.test", rec.Gi)
	assert.Equal(t, "https://alice.agents.example.test/.well-known/jwks.json", rec.Ku)
	assert.Equal(t, "https://example.test/.well-known/dnsid/entity.jwks", rec.Ek)
	assert.Equal(t, "https://registry.example.test/.well-known/dnsid/status/alice.agents.example.test", rec.Su)
	assert.True(t, strings.HasPrefix(rec.Lr, "c2sp-tlog:public:"+tlogPrefix+"#"), "lr names the agent's stream: %s", rec.Lr)
	assert.Nil(t, rec.Cu)

	got, _ := decodeAgent(t, getAgent(t, h, "alice.agents.example.test"))
	assert.Equal(t, rec, got.Record, "the status route reports the same derivation")
}

// TestRecordMatchesPublished: the answer's record holds every tag of the
// _dnsid record the registry signs and publishes, but sg, with the same
// value (ADR 0009), cu included.
func TestRecordMatchesPublished(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	resp := create(t, h, `{"fqdn":"abababababababab.agents.example.test","public_key":`+string(publicJWK(t))+`,"capabilities_url":"https://alice.example.test/caps"}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var created generated.RegisteredAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))

	agent, err := store.GetAgent(t.Context(), created.Fqdn)
	require.NoError(t, err)
	txt, err := r.SignedRecord(agent)
	require.NoError(t, err)
	published, err := dnsid.ParseTXTRecord(txt)
	require.NoError(t, err)
	want := published.Tags()
	delete(want, "sg")

	raw, err := json.Marshal(created.Record)
	require.NoError(t, err)
	var got map[string]string
	require.NoError(t, json.Unmarshal(raw, &got))
	assert.Equal(t, want, got)
}

// TestCreateAgentMinimal sends a name and a key alone. The display name
// is absent from the answer, not empty.
func TestCreateAgentMinimal(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	resp := create(t, h, `{"fqdn":"abababababababab.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var raw map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&raw))
	assert.NotContains(t, raw, "display_name")
	assert.Equal(t, "agents.example.test", raw["record"].(map[string]any)["gi"], "the entity defaults to the zone")
	assert.NotContains(t, raw["record"], "cu")
}

// TestCreateAgentReplay: the same registration sent again, an hour later,
// answers 200 with the 201's body byte for byte and stores nothing; another
// display name is 409 agent_exists.
func TestCreateAgentReplay(t *testing.T) {
	clock := t0
	r, store := newRegistryWithClock(t, "agents.example.test", "", func() time.Time { return clock })
	h := New(Deps{Authenticator: anonymous, Registry: r})
	body := `{"fqdn":"abababababababab.agents.example.test","display_name":"Alice's agent","public_key":` + string(publicJWK(t)) + `}`
	read := func(resp *http.Response) []byte {
		t.Helper()
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return raw
	}

	first := create(t, h, body)
	require.Equal(t, http.StatusCreated, first.StatusCode)
	want := read(first)
	clock = t0.Add(time.Hour)
	again := create(t, h, body)
	require.Equal(t, http.StatusOK, again.StatusCode)
	assert.Equal(t, string(want), string(read(again)), "the first answer again")

	all, err := store.ListAgents(t.Context(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Len(t, all, 1, "nothing stored")

	changed := create(t, h, strings.Replace(body, "Alice's agent", "Bob's agent", 1))
	defer changed.Body.Close()
	assert.Equal(t, http.StatusConflict, changed.StatusCode)
	assert.Equal(t, "agent_exists", decodeError(t, changed).Error)
}

func TestCreateAgentRefusals(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	key := string(publicJWK(t))
	p256 := string(testkeys.JWK(t, "p256"))
	taken := create(t, h, `{"fqdn":"taken.agents.example.test","public_key":`+key+`}`)
	taken.Body.Close()
	require.Equal(t, http.StatusCreated, taken.StatusCode)

	tests := []struct {
		name        string
		body        string
		wantStatus  int
		wantCode    string
		wantMessage string
	}{
		{"missing key", `{"fqdn":"alice.agents.example.test"}`, http.StatusBadRequest, "bad_request", `property "public_key" is missing`},
		{"missing fqdn", `{"public_key":` + key + `}`, http.StatusBadRequest, "bad_request", `property "fqdn" is missing`},
		{"empty body", `{}`, http.StatusBadRequest, "bad_request", `property "fqdn" is missing`},
		{"null key", `{"fqdn":"abababababababab.agents.example.test","public_key":null}`, http.StatusBadRequest, "bad_request", "public_key"},
		{"key is not a JWK", `{"fqdn":"abababababababab.agents.example.test","public_key":{"hello":"world"}}`, http.StatusBadRequest, "invalid_public_key", "invalid operational key"},
		{"key is ES256", `{"fqdn":"abababababababab.agents.example.test","public_key":` + p256 + `}`, http.StatusBadRequest, "invalid_public_key", "not OKP"},
		{"fqdn outside the zone", `{"fqdn":"alice.example.test","public_key":` + key + `}`, http.StatusBadRequest, "domain_outside_zone", "no zone this registry holds covers alice.example.test"},
		{"fqdn is the zone, the entity and the API's host", `{"fqdn":"agents.example.test","public_key":` + key + `}`, http.StatusBadRequest, "domain_reserved", "agents.example.test is the entity"},
		{"fqdn is not a name", `{"fqdn":"not a name.agents.example.test","public_key":` + key + `}`, http.StatusBadRequest, "invalid_domain", "invalid"},
		{"capabilities not https", `{"fqdn":"abababababababab.agents.example.test","capabilities_url":"http://alice.example.test/caps","public_key":` + key + `}`, http.StatusBadRequest, "invalid_capabilities_url", "https"},
		{"capabilities with fragment", `{"fqdn":"abababababababab.agents.example.test","capabilities_url":"https://alice.example.test/caps#x","public_key":` + key + `}`, http.StatusBadRequest, "invalid_capabilities_url", "fragment"},
		{"capabilities over 256 characters", `{"fqdn":"abababababababab.agents.example.test","capabilities_url":"https://alice.example.test/` + strings.Repeat("c", 231) + `","public_key":` + key + `}`, http.StatusBadRequest, "bad_request", "256"},
		{"name taken", `{"fqdn":"Taken.agents.example.test","public_key":` + string(testkeys.JWK(t, "ed25519-b")) + `}`, http.StatusConflict, "agent_exists", "already exists"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := create(t, h, tt.body)
			defer resp.Body.Close()
			require.Equal(t, tt.wantStatus, resp.StatusCode)
			body := decodeError(t, resp)
			assert.Equal(t, tt.wantCode, body.Error)
			assert.Contains(t, body.Message, tt.wantMessage)
		})
	}

	all, err := store.ListAgents(t.Context(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Len(t, all, 1, "a refused registration stored nothing")

	t.Run("public_key must be an object", func(t *testing.T) {
		resp := create(t, h, `{"fqdn":"abababababababab.agents.example.test","public_key":"not an object"}`)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "the validator refuses it before the handler")
		assert.Equal(t, "bad_request", decodeError(t, resp).Error)
	})
	t.Run("no authenticator", func(t *testing.T) {
		resp := create(t, New(Deps{Registry: r}), `{"fqdn":"abababababababab.agents.example.test","public_key":`+key+`}`)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})
	t.Run("no registry", func(t *testing.T) {
		resp := create(t, New(Deps{Authenticator: anonymous}), `{"fqdn":"abababababababab.agents.example.test","public_key":`+key+`}`)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})
}

// TestCreateAgentDisplayName checks that an internationalised name comes
// back in its Unicode form as fqdn_display and its ASCII form as fqdn.
func TestCreateAgentDisplayName(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	resp := create(t, h, `{"fqdn":"bücher.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var created generated.RegisteredAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	assert.Equal(t, "xn--bcher-kva.agents.example.test", created.Fqdn)
	assert.Equal(t, "bücher.agents.example.test", created.FqdnDisplay)
}

// skipSDK is why the tests that call the server through dnsid-go skip.
const skipSDK = "dnsid-go v0.49.0 calls /api/v1; unskip when it has a /v2 client (#245)"

// TestCreateAgentWithSDK registers through dnsid-go's client, which
// checks the answer the way every SDK user will: the status, the identity
// and the publication configuration must satisfy it.
func TestCreateAgentWithSDK(t *testing.T) {
	t.Skip(skipSDK)
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	srv := httptest.NewServer(New(Deps{Authenticator: anonymous, Registry: r}))
	defer srv.Close()
	client, err := dnsid.NewRegistryClientWithOptions(srv.URL, dnsid.WithRegistryHTTPClient(srv.Client()))
	require.NoError(t, err)

	keys := dnsid.GenerateEd25519KeyProvider()
	created, err := client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Managed: true, Name: "sdk", Domain: "sdk.agents.example.test", PublicKey: keys.JWK()})
	require.NoError(t, err)
	assert.Equal(t, "sdk.agents.example.test", created.Domain)
	assert.Equal(t, created.Domain, created.ID)
	assert.Equal(t, "VERIFICATION", created.Status)
	assert.Equal(t, "sdk", created.Name)
	assert.Equal(t, "example.test", created.PublicationConfig.GovernanceID)

	// Another key at the name is another registration, so the SDK sees 409.
	_, err = client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Managed: true, Domain: "sdk.agents.example.test", PublicKey: dnsid.GenerateEd25519KeyProvider().JWK()})
	var apiErr *dnsid.RegistryAPIError
	require.ErrorAs(t, err, &apiErr, "the SDK surfaces the refusal")
	assert.Equal(t, http.StatusConflict, apiErr.StatusCode)
	assert.Equal(t, "agent_exists", apiErr.Code)
}

// getAgent fetches the status route for fqdn, spelled as given, and
// returns the response.
func getAgent(t *testing.T, h http.Handler, fqdn string) *http.Response {
	t.Helper()
	return serve(t, h, httptest.NewRequest(http.MethodGet, "/v2/agent/"+fqdn+"/status", nil))
}

// decodeAgent decodes a 200 answer of an status route both as the
// contract's type and as a map, for checks on which keys are present.
func decodeAgent(t *testing.T, resp *http.Response) (generated.Agent, map[string]any) {
	t.Helper()
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var detail generated.Agent
	require.NoError(t, json.Unmarshal(body, &detail))
	var raw map[string]any
	require.NoError(t, json.Unmarshal(body, &raw))
	return detail, raw
}

// TestGetAgent is the done-when check of step 2.3 on the server side: a
// registered agent reads back in PROVISIONING with the times the registry
// recorded, under any spelling of its name, in the shape the registration
// answered without its ISSUANCE entry.
func TestGetAgent(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	created := create(t, h, `{"fqdn":"abababababababab.agents.example.test","display_name":"Alice's agent","public_key":`+string(publicJWK(t))+`,"capabilities_url":"https://alice.example.test/caps"}`)
	defer created.Body.Close()
	require.Equal(t, http.StatusCreated, created.StatusCode)
	var registered map[string]any
	require.NoError(t, json.NewDecoder(created.Body).Decode(&registered))
	const fqdn = "abababababababab.agents.example.test"

	detail, raw := decodeAgent(t, getAgent(t, h, "ABABABABABABABAB.Agents.Example.Test"))
	assert.Equal(t, fqdn, detail.Fqdn)
	assert.Equal(t, fqdn, detail.FqdnDisplay)
	assert.NotEmpty(t, detail.StreamId)
	require.NotNil(t, detail.DisplayName)
	assert.Equal(t, "Alice's agent", *detail.DisplayName)
	assert.Equal(t, generated.AgentStatePROVISIONING, detail.State)
	assert.WithinDuration(t, t0, detail.LastTransitionAt, 0)
	assert.Nil(t, detail.RevocationReason)
	assert.Equal(t, generated.DNSStateNone, detail.Dns, "nothing is published before the ISSUANCE is submitted")
	assert.WithinDuration(t, t0, detail.CreatedAt, 0)
	assert.Equal(t, "example.test", detail.Record.Gi)
	assert.Equal(t, "https://"+fqdn+"/.well-known/jwks.json", detail.Record.Ku)
	require.NotNil(t, detail.Record.Cu)
	assert.Equal(t, "https://alice.example.test/caps", *detail.Record.Cu)

	delete(registered, "issuance_entry")
	assert.Equal(t, registered, raw, "the registration answered the same agent")
	for _, absent := range []string{"revocation_reason", "status", "protocolStatus", "status_url", "managed", "revoked_at", "updated_at"} {
		assert.NotContains(t, raw, absent)
	}
}

// TestGetAgentChainHead: the status lists the submitted ISSUANCE as
// pending with its hash, then reports it as the chain head with the
// index and event reference a resubmit answers, and dns follows.
func TestGetAgentChainHead(t *testing.T) {
	h, r, _ := issuanceServer(t, openTLog(t))
	prepared, lr := prepare(t, h)
	detail := agentStatus(t, h)
	assert.Nil(t, detail.ChainHead, "prepared")
	assert.Empty(t, detail.PendingEntries, "prepared")
	assert.Equal(t, generated.DNSStateNone, detail.Dns, "prepared")
	entry := countersign(t, lr, prepared)
	resp, raw := postEntry(t, h, issuanceFQDN, "events", entry)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	var queued generated.SubmissionResult
	require.NoError(t, json.Unmarshal(raw, &queued))
	detail = agentStatus(t, h)
	assert.Nil(t, detail.ChainHead)
	require.Len(t, detail.PendingEntries, 1)
	pending := detail.PendingEntries[0]
	assert.Equal(t, generated.LogEventTypeISSUANCE, pending.Type)
	assert.Equal(t, uint64(0), pending.Seq)
	assert.Equal(t, queued.EntryHash, pending.EntryHash, "the hash the 202 named")
	assert.Equal(t, eventID(t, lr, entry), pending.EventId)
	assert.Equal(t, 0, pending.Attempts)
	assert.False(t, pending.QueuedAt.IsZero())
	assert.Equal(t, generated.DNSStatePending, detail.Dns, "published from the journal write, finished with the row")
	runRegistry(t, r)
	waitLogged(t, h)
	detail = agentStatus(t, h)
	assert.Empty(t, detail.PendingEntries)
	assert.Equal(t, generated.DNSStatePublished, detail.Dns)
	resp, raw = postEntry(t, h, issuanceFQDN, "events", entry)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var accepted generated.SubmissionResult
	require.NoError(t, json.Unmarshal(raw, &accepted))
	require.NotNil(t, accepted.Index)
	require.NotNil(t, accepted.EventRef)
	assert.Equal(t, generated.ChainHead{Type: generated.LogEventTypeISSUANCE, Seq: 0, Index: *accepted.Index, EventId: eventID(t, lr, entry), EntryHash: queued.EntryHash, EventRef: *accepted.EventRef}, *detail.ChainHead, "what a resubmit answers")

	t.Run("revoked after the 202", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		prepared, lr := prepare(t, h)
		resp, _ := postEntry(t, h, issuanceFQDN, "events", countersign(t, lr, prepared))
		require.Equal(t, http.StatusAccepted, resp.StatusCode)
		status, body := lifecycle(t, h, "cancel", "")
		require.Equalf(t, http.StatusConflict, status, "body: %s", body)
		assert.Contains(t, string(body), "issuance in progress")
		status, body = lifecycle(t, h, "revoke", `{"reason":"keyCompromise"}`)
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		assert.Contains(t, string(body), `"state":"REVOKED"`)
		detail := agentStatus(t, h)
		assert.Equal(t, generated.AgentStateREVOKED, detail.State)
		require.NotNil(t, detail.ChainHead, "the revoke's walk appends both entries")
		assert.Equal(t, generated.LogEventTypeREVOCATION, detail.ChainHead.Type)
		assert.Equal(t, uint64(1), detail.ChainHead.Seq)
		assert.Empty(t, detail.PendingEntries)
		assert.Equal(t, generated.DNSStateWithdrawn, detail.Dns)
	})
	t.Run("revoked after the 202 while the log fails", func(t *testing.T) {
		l := &flakyLog{Log: openTLog(t), appendErr: assert.AnError}
		h, _, _ := issuanceServer(t, l)
		prepared, lr := prepare(t, h)
		resp, _ := postEntry(t, h, issuanceFQDN, "events", countersign(t, lr, prepared))
		require.Equal(t, http.StatusAccepted, resp.StatusCode)
		status, body := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		detail := agentStatus(t, h)
		assert.Nil(t, detail.ChainHead)
		assert.Equal(t, []string{"ISSUANCE", "REVOCATION"}, pendingTypes(detail), "both queued, oldest first")
		assert.Equal(t, generated.DNSStatePending, detail.Dns)
	})
	t.Run("revoked while the log fails", func(t *testing.T) {
		l := &flakyLog{Log: openTLog(t)}
		h, r, _ := issuanceServer(t, l)
		activateAgent(t, h, r)
		issued := agentStatus(t, h).ChainHead
		require.NotNil(t, issued)
		l.appendErr = assert.AnError
		status, body := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		detail := agentStatus(t, h)
		assert.Equal(t, issued, detail.ChainHead, "the head stays at the ISSUANCE")
		assert.Equal(t, []string{"REVOCATION"}, pendingTypes(detail))
		require.Len(t, detail.PendingEntries, 1)
		assert.Equal(t, uint64(1), detail.PendingEntries[0].Seq)
		assert.Positive(t, detail.PendingEntries[0].Attempts, "the failed append is counted")
		assert.Equal(t, generated.DNSStatePending, detail.Dns)
	})
	t.Run("cancelled", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		status, body := lifecycle(t, h, "cancel", "")
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		var detail generated.Agent
		require.NoError(t, json.Unmarshal(body, &detail))
		assert.Nil(t, detail.ChainHead)
		assert.Empty(t, detail.PendingEntries, "a cancel writes no entry")
		assert.Equal(t, generated.DNSStateNone, detail.Dns, "nothing was ever written")
	})
}

// refusingLog is a tessera log whose Append fails once refuse is set.
type refusingLog struct {
	*tessera.Log
	refuse atomic.Bool
}

func (l *refusingLog) Append(ctx context.Context, entry []byte) (uint64, error) {
	if l.refuse.Load() {
		return 0, errors.New("the log refuses the entry")
	}
	return l.Log.Append(ctx, entry)
}

// TestGetAgentKeyRotationPending: while a KEY_ROTATION is journaled
// and the log refuses it, the status lists it as pending, keeps the
// ISSUANCE as the head with its event ID, and ku serves the old key.
func TestGetAgentKeyRotationPending(t *testing.T) {
	l := &refusingLog{Log: openTLog(t)}
	h, r, _ := issuanceServer(t, l)
	activateAgent(t, h, r)
	issued := agentStatus(t, h).ChainHead
	l.refuse.Store(true)

	resp, body := postEntry(t, h, issuanceFQDN, "events", signedRotation(t, h, "ed25519-a-private", "ed25519-c-private", nil))
	require.Equalf(t, http.StatusAccepted, resp.StatusCode, "body: %s", body)
	detail := agentStatus(t, h)
	assert.Equal(t, []string{"KEY_ROTATION"}, pendingTypes(detail))
	assert.Equal(t, generated.AgentStateACTIVE, detail.State)
	require.NotNil(t, detail.ChainHead)
	assert.Equal(t, *issued, *detail.ChainHead, "the ISSUANCE stays the head")
	assert.NotEmpty(t, detail.ChainHead.EventId)
	agent, err := r.Get(context.Background(), issuanceFQDN)
	require.NoError(t, err)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), agent.OperationalKey.KID(), "ku serves the old key")
}

// pendingTypes is the types of the status's pending entries, in order.
func pendingTypes(detail generated.Agent) []string {
	types := []string{}
	for _, e := range detail.PendingEntries {
		types = append(types, string(e.Type))
	}
	return types
}

// TestGetAgentAfterTransition drives the agent on through the store,
// the way step 5.3 will through the registry, and checks the times follow
// the transition. A revoked agent then carries its reason.
func TestGetAgentAfterTransition(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	created := create(t, h, `{"fqdn":"alice.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	created.Body.Close()
	require.Equal(t, http.StatusCreated, created.StatusCode)
	const fqdn = "alice.agents.example.test"
	t1 := t0.Add(time.Minute)

	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t1))
	agent.Head = &registry.ChainHead{Type: dnsidlog.LogEventIssuance, EventID: "issued"}
	require.NoError(t, store.UpdateAgent(t.Context(), agent))

	t.Run("active", func(t *testing.T) {
		detail, raw := decodeAgent(t, getAgent(t, h, fqdn))
		assert.Equal(t, generated.AgentStateACTIVE, detail.State)
		assert.WithinDuration(t, t1, detail.LastTransitionAt, 0)
		assert.WithinDuration(t, t0, detail.CreatedAt, 0, "created_at does not move")
		assert.Equal(t, generated.DNSStatePublished, detail.Dns)
		assert.Equal(t, []any{}, raw["pending_entries"], "an empty list, never null")
		assert.NotContains(t, raw, "display_name", "no display name was given")
	})

	t2 := t1.Add(time.Minute)
	require.NoError(t, agent.Revoke("keyCompromise", t2))
	require.NoError(t, store.UpdateAgent(t.Context(), agent))

	t.Run("revoked, REVOCATION unfinished", func(t *testing.T) {
		detail, _ := decodeAgent(t, getAgent(t, h, fqdn))
		assert.Equal(t, generated.DNSStatePending, detail.Dns, "the head is still the ISSUANCE")
	})

	agent.Head = &registry.ChainHead{Type: dnsidlog.LogEventRevocation, Sequence: 1, EventID: "revoked"}
	require.NoError(t, store.UpdateAgent(t.Context(), agent))

	t.Run("revoked", func(t *testing.T) {
		detail, _ := decodeAgent(t, getAgent(t, h, fqdn))
		assert.Equal(t, generated.AgentStateREVOKED, detail.State)
		require.NotNil(t, detail.RevocationReason)
		assert.Equal(t, generated.RevocationReasonKeyCompromise, *detail.RevocationReason)
		assert.WithinDuration(t, t2, detail.LastTransitionAt, 0)
		assert.Equal(t, generated.DNSStateWithdrawn, detail.Dns, "a revoked agent's records are withdrawn")
	})
}

func TestGetAgentRefusals(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})

	for name, fqdn := range map[string]string{
		"unknown agent":        "nobody.agents.example.test",
		"outside the zone":     "nobody.example.test",
		"not a name":           "not%20a%20name",
		"label too long":       strings.Repeat("a", 64) + ".agents.example.test",
		"reserved for nothing": "no-such-agent.invalid",
	} {
		t.Run(name, func(t *testing.T) {
			resp := getAgent(t, h, fqdn)
			defer resp.Body.Close()
			require.Equal(t, http.StatusNotFound, resp.StatusCode)
			body := decodeError(t, resp)
			assert.Equal(t, "not_found", body.Error)
			assert.Contains(t, body.Message, "no agent")
		})
	}
	t.Run("no authenticator", func(t *testing.T) {
		resp := getAgent(t, New(Deps{Registry: r}), "nobody.agents.example.test")
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})
	t.Run("no registry", func(t *testing.T) {
		resp := getAgent(t, New(Deps{Authenticator: anonymous}), "nobody.agents.example.test")
		defer resp.Body.Close()
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})
}

// TestGetAgentWithSDK polls the status through dnsid-go's client, the
// way an SDK user waits for verification, and sees the 404 as the SDK
// reports it.
func TestGetAgentWithSDK(t *testing.T) {
	t.Skip(skipSDK)
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	srv := httptest.NewServer(New(Deps{Authenticator: anonymous, Registry: r}))
	defer srv.Close()
	client, err := dnsid.NewRegistryClientWithOptions(srv.URL, dnsid.WithRegistryHTTPClient(srv.Client()))
	require.NoError(t, err)
	created, err := client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Managed: true, Name: "sdk", PublicKey: dnsid.GenerateEd25519KeyProvider().JWK()})
	require.NoError(t, err)

	detail, err := client.GetAgentStatus(t.Context(), created.Domain)
	require.NoError(t, err)
	assert.Equal(t, created.ID, detail.ID)
	assert.Equal(t, created.Domain, detail.Domain)
	assert.Equal(t, "VERIFICATION", detail.Status)
	assert.Equal(t, "dnsid", detail.Managed)
	assert.Equal(t, "sdk", detail.Name)
	require.NotNil(t, detail.ProtocolStatus)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, detail.ProtocolStatus.State)
	assert.NoError(t, detail.ProtocolStatus.Validate(), "the SDK accepts the protocol status as a status document")
	assert.Empty(t, detail.Challenge, "this server issues no challenge")
	assert.Nil(t, detail.ChallengeExpiresAt)
	assert.WithinDuration(t, t0, detail.CreatedAt, 0)
	assert.Equal(t, created.PublicationConfig, detail.PublicationConfig, "the status reports the same publication configuration as the registration")

	_, err = client.GetAgentStatus(t.Context(), "nobody.agents.example.test")
	var apiErr *dnsid.RegistryAPIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusNotFound, apiErr.StatusCode)
	assert.Equal(t, "not_found", apiErr.Code)
}

// TestAnswerTimesAreWholeSeconds reads an agent stored before the registry
// truncated its times, which answers in UTC to the whole second anyway.
func TestAnswerTimesAreWholeSeconds(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "example.test")
	stored := t0.Add(750 * time.Millisecond).In(time.FixedZone("UTC+2", 2*60*60))
	const fqdn = "old.agents.example.test"
	require.NoError(t, store.CreateAgent(context.Background(), &registry.Agent{
		FQDN: fqdn, Zone: "agents.example.test", CreatedAt: stored,
		State: dnsidlog.AgentStateProvisioning, LastTransitionAt: stored,
	}))
	h := New(Deps{Authenticator: anonymous, Registry: r})

	want := t0.UTC().Format(time.RFC3339)
	_, raw := decodeAgent(t, getAgent(t, h, fqdn))
	assert.Equal(t, want, raw["created_at"])
	assert.Equal(t, want, raw["last_transition_at"])

	resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/v2/agent", nil))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"created_at":"`+want+`"`)
	assert.Contains(t, string(body), `"last_transition_at":"`+want+`"`)
}
