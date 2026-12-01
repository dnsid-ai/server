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
		Rand:   strings.NewReader(strings.Repeat("\xab", 1024)),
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
// 201 with id, domain and status, the agent in the store in PROVISIONING
// with its key, the answer carrying its ISSUANCE entry, and the
// URLs derived from the zone, the entity and the request.
func TestCreateAgent(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	key := publicJWK(t)

	resp := create(t, h, `{"managed":true,"name":"Alice's agent","public_key":`+string(key)+`,"capabilities_url":"https://alice.example.test/caps"}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var created generated.CreatedAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))

	const fqdn = "abababababababab.agents.example.test"
	assert.Equal(t, fqdn, created.Id)
	assert.Equal(t, fqdn, created.Domain)
	assert.Equal(t, fqdn, created.DomainDisplay)
	assert.Equal(t, generated.RegistryStatusVERIFICATION, created.Status)
	assert.Equal(t, "http://example.com/v2/agent/"+fqdn+"/status", created.StatusUrl, "the status URL is on the origin the caller used")
	require.NotNil(t, created.Name)
	assert.Equal(t, "Alice's agent", *created.Name)

	pc := created.PublicationConfig
	assert.Equal(t, dnsid.DefaultPublishProfile, pc.PublishProfile)
	assert.Equal(t, "example.test", pc.GovernanceId)
	assert.Equal(t, "https://"+fqdn+"/.well-known/jwks.json", pc.KuUrl)
	assert.Equal(t, "https://example.test/.well-known/dnsid/entity.jwks", pc.EkUrl)
	assert.Equal(t, "https://agents.example.test/.well-known/dnsid/status/"+fqdn, pc.StatusUrl)
	assert.True(t, strings.HasPrefix(pc.LogRef, "c2sp-tlog:public:"+tlogPrefix+"#"), "lr names the agent's stream: %s", pc.LogRef)
	require.NotNil(t, pc.CapabilitiesUrl)
	assert.Equal(t, "https://alice.example.test/caps", *pc.CapabilitiesUrl)
	assert.Nil(t, pc.MaxKeyAge)

	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
	storedKey, err := json.Marshal(agent.OperationalKey)
	require.NoError(t, err)
	assert.JSONEq(t, string(key), string(storedKey))
	assert.Equal(t, "Alice's agent", agent.Name)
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
	body := `{"domain":"` + fqdn + `","public_key":` + string(publicJWK(t)) + `}`

	down.Store(true)
	resp := create(t, h, body)
	resp.Body.Close()
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	status := getStatus(t, h, fqdn)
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
	resp := create(t, h, `{"domain":"`+fqdn+`","public_key":`+key+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	body := decodeError(t, resp)
	assert.Equal(t, "invalid_public_key", body.Error)
	assert.Contains(t, body.Message, "entry must be between 1 and 65535 bytes")
	_, err := r.Get(t.Context(), fqdn)
	require.ErrorIs(t, err, registry.ErrAgentNotFound, "nothing is stored")

	resp = create(t, h, `{"domain":"`+fqdn+`","public_key":`+raw+`}`)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusCreated, resp.StatusCode, "the name is free after the refused registration")
}

// TestCreateAgentJWKMember checks a fractional extension member supported by JCS.
func TestCreateAgentJWKMember(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	const fqdn = "alice.agents.example.test"
	key := strings.TrimSuffix(strings.TrimSpace(string(publicJWK(t))), "}") + `,"foo":1.5}`
	resp := create(t, h, `{"domain":"`+fqdn+`","public_key":`+key+`}`)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	status := getStatus(t, h, fqdn)
	status.Body.Close()
	assert.Equal(t, http.StatusOK, status.StatusCode)
}

// TestCreateAgentPublicationWithExternalURL checks that publication_config
// carries the registry's derivation when the entity and the external URL
// are names other than the zone: the agent, the entity and the API on
// three different hosts.
func TestCreateAgentPublicationWithExternalURL(t *testing.T) {
	signer, err := signermemory.New()
	require.NoError(t, err)
	r := newRegistryWithSigner(t, "agents.example.test", "example.test", "https://registry.example.test", signer)
	h := New(Deps{Authenticator: anonymous, Registry: r})
	resp := create(t, h, `{"managed":true,"domain":"alice.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var created generated.CreatedAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	pc := created.PublicationConfig
	assert.Equal(t, "example.test", pc.GovernanceId)
	assert.Equal(t, "https://alice.agents.example.test/.well-known/jwks.json", pc.KuUrl)
	assert.Equal(t, "https://example.test/.well-known/dnsid/entity.jwks", pc.EkUrl)
	assert.Equal(t, "https://registry.example.test/.well-known/dnsid/status/alice.agents.example.test", pc.StatusUrl)
	assert.True(t, strings.HasPrefix(pc.LogRef, "c2sp-tlog:public:"+tlogPrefix+"#"), "lr names the agent's stream: %s", pc.LogRef)
	assert.Nil(t, pc.CapabilitiesUrl)

	detail, _ := decodeDetail(t, getStatus(t, h, "alice.agents.example.test"))
	assert.Equal(t, pc, detail.PublicationConfig, "the status reports the same derivation")
}

// TestCreateAgentMinimal sends what dnsid-go sends at the least: managed
// and a key. The name is absent from the answer, not empty.
func TestCreateAgentMinimal(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	resp := create(t, h, `{"managed":true,"public_key":`+string(publicJWK(t))+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var raw map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&raw))
	assert.NotContains(t, raw, "name")
	assert.Equal(t, "agents.example.test", raw["publication_config"].(map[string]any)["governance_id"], "the entity defaults to the zone")
	assert.NotContains(t, raw["publication_config"], "capabilities_url")
}

func TestCreateAgentRefusals(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	key := string(publicJWK(t))
	p256 := string(testkeys.JWK(t, "p256"))
	taken := create(t, h, `{"domain":"taken.agents.example.test","public_key":`+key+`}`)
	taken.Body.Close()
	require.Equal(t, http.StatusCreated, taken.StatusCode)

	tests := []struct {
		name        string
		body        string
		wantStatus  int
		wantCode    string
		wantMessage string
	}{
		{"self-managed", `{"managed":false,"domain":"alice.example.test","public_key":` + key + `}`, http.StatusForbidden, "self_managed_disabled", "managed agents only"},
		{"self-managed without a key", `{"managed":false,"domain":"alice.example.test"}`, http.StatusForbidden, "self_managed_disabled", "managed agents only"},
		{"missing key", `{"managed":true}`, http.StatusBadRequest, "invalid_public_key", "public_key is required"},
		{"empty body", `{}`, http.StatusBadRequest, "invalid_public_key", "public_key is required"},
		{"key is not a JWK", `{"public_key":{"hello":"world"}}`, http.StatusBadRequest, "invalid_public_key", "invalid operational key"},
		{"key is ES256", `{"public_key":` + p256 + `}`, http.StatusBadRequest, "invalid_public_key", "not OKP"},
		{"domain outside the zone", `{"domain":"alice.example.test","public_key":` + key + `}`, http.StatusBadRequest, "domain_outside_zone", "no zone this registry holds covers alice.example.test"},
		{"domain is the zone, the entity and the API's host", `{"domain":"agents.example.test","public_key":` + key + `}`, http.StatusBadRequest, "domain_reserved", "agents.example.test is the entity"},
		{"domain is not a name", `{"domain":"not a name.agents.example.test","public_key":` + key + `}`, http.StatusBadRequest, "invalid_domain", "invalid"},
		{"capabilities not https", `{"capabilities_url":"http://alice.example.test/caps","public_key":` + key + `}`, http.StatusBadRequest, "invalid_capabilities_url", "https"},
		{"capabilities with fragment", `{"capabilities_url":"https://alice.example.test/caps#x","public_key":` + key + `}`, http.StatusBadRequest, "invalid_capabilities_url", "fragment"},
		{"name taken", `{"domain":"Taken.agents.example.test","public_key":` + key + `}`, http.StatusConflict, "agent_exists", "already exists"},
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

	all, err := store.ListAgents(t.Context(), "", 0)
	require.NoError(t, err)
	assert.Len(t, all, 1, "a refused registration stored nothing")

	t.Run("public_key must be an object", func(t *testing.T) {
		resp := create(t, h, `{"public_key":"not an object"}`)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "the validator refuses it before the handler")
		assert.Equal(t, "bad_request", decodeError(t, resp).Error)
	})
	t.Run("no authenticator", func(t *testing.T) {
		resp := create(t, New(Deps{Registry: r}), `{"public_key":`+key+`}`)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})
	t.Run("no registry", func(t *testing.T) {
		resp := create(t, New(Deps{Authenticator: anonymous}), `{"public_key":`+key+`}`)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})
}

// TestCreateAgentStatusURL checks the origin of status_url follows the
// request: the Host header, TLS on the connection, and the ingress's
// X-Forwarded-Proto.
func TestCreateAgentStatusURL(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	key := string(publicJWK(t))
	statusURL := func(resp *http.Response) string {
		t.Helper()
		defer resp.Body.Close()
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		var created generated.CreatedAgent
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
		return created.StatusUrl
	}

	resp := create(t, h, `{"domain":"a.agents.example.test","public_key":`+key+`}`, "Host", "registry.example.test:8443")
	assert.Equal(t, "http://registry.example.test:8443/v2/agent/a.agents.example.test/status", statusURL(resp))

	resp = create(t, h, `{"domain":"b.agents.example.test","public_key":`+key+`}`, "Host", "registry.example.test", "X-Forwarded-Proto", "https, http")
	assert.Equal(t, "https://registry.example.test/v2/agent/b.agents.example.test/status", statusURL(resp))

	req := httptest.NewRequest(http.MethodPost, "https://registry.example.test/v2/agent", strings.NewReader(`{"domain":"c.agents.example.test","public_key":`+key+`}`))
	req.Header.Set("Content-Type", "application/json")
	assert.Equal(t, "https://registry.example.test/v2/agent/c.agents.example.test/status", statusURL(serve(t, h, req)))
}

// TestCreateAgentDisplayName checks that an internationalised name comes
// back in its Unicode form as domain_display and its ASCII form as domain.
func TestCreateAgentDisplayName(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	resp := create(t, h, `{"domain":"bücher.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var created generated.CreatedAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	assert.Equal(t, "xn--bcher-kva.agents.example.test", created.Domain)
	assert.Equal(t, "bücher.agents.example.test", created.DomainDisplay)
}

// skipSDK is why the tests that call the server through dnsid-go skip.
const skipSDK = "dnsid-go v0.49.0 calls /api/v1; unskip when it has a /v2 client (#171)"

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
	created, err := client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Managed: true, Name: "sdk", PublicKey: keys.JWK()})
	require.NoError(t, err)
	assert.Equal(t, "abababababababab.agents.example.test", created.Domain)
	assert.Equal(t, created.Domain, created.ID)
	assert.Equal(t, "VERIFICATION", created.Status)
	assert.Equal(t, "sdk", created.Name)
	assert.Equal(t, "example.test", created.PublicationConfig.GovernanceID)

	_, err = client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Managed: true, Domain: "sdk.agents.example.test", PublicKey: keys.JWK()})
	require.NoError(t, err)
	_, err = client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Managed: true, Domain: "sdk.agents.example.test", PublicKey: keys.JWK()})
	var apiErr *dnsid.RegistryAPIError
	require.ErrorAs(t, err, &apiErr, "the SDK surfaces the refusal")
	assert.Equal(t, http.StatusConflict, apiErr.StatusCode)
	assert.Equal(t, "agent_exists", apiErr.Code)
}

func TestRegistryStatus(t *testing.T) {
	want := map[dnsidlog.AgentState]generated.RegistryStatus{
		dnsidlog.AgentStatePending:      generated.RegistryStatusPENDING,
		dnsidlog.AgentStateProvisioning: generated.RegistryStatusVERIFICATION,
		dnsidlog.AgentStateVerifying:    generated.RegistryStatusVERIFIED,
		dnsidlog.AgentStateActive:       generated.RegistryStatusREADY,
		dnsidlog.AgentStateRetired:      generated.RegistryStatusRETIRED,
		dnsidlog.AgentStateRevoked:      generated.RegistryStatusREVOKED,
	}
	for state, status := range want {
		assert.Equalf(t, status, registryStatus(state), "registryStatus(%s)", state)
	}
}

// getStatus fetches the status route for fqdn, spelled as given, and
// returns the response.
func getStatus(t *testing.T, h http.Handler, fqdn string) *http.Response {
	t.Helper()
	return serve(t, h, httptest.NewRequest(http.MethodGet, "/v2/agent/"+fqdn+"/status", nil))
}

// decodeDetail decodes a 200 answer of the status route both as the
// contract's type and as a map, for checks on which keys are present.
func decodeDetail(t *testing.T, resp *http.Response) (generated.AgentDetail, map[string]any) {
	t.Helper()
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var detail generated.AgentDetail
	require.NoError(t, json.Unmarshal(body, &detail))
	var raw map[string]any
	require.NoError(t, json.Unmarshal(body, &raw))
	return detail, raw
}

// TestGetAgentStatus is the done-when check of step 2.3 on the server
// side: a registered agent reads back in PROVISIONING, under the SDK's
// status name and the spec state, with the times the registry recorded,
// under any spelling of its name.
func TestGetAgentStatus(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	created := create(t, h, `{"managed":true,"name":"Alice's agent","public_key":`+string(publicJWK(t))+`,"capabilities_url":"https://alice.example.test/caps"}`)
	created.Body.Close()
	require.Equal(t, http.StatusCreated, created.StatusCode)
	const fqdn = "abababababababab.agents.example.test"

	detail, raw := decodeDetail(t, getStatus(t, h, "ABABABABABABABAB.Agents.Example.Test"))
	assert.Equal(t, fqdn, detail.Id)
	assert.Equal(t, fqdn, detail.Domain)
	assert.Equal(t, fqdn, detail.DomainDisplay)
	require.NotNil(t, detail.Name)
	assert.Equal(t, "Alice's agent", *detail.Name)
	assert.Equal(t, generated.RegistryStatusVERIFICATION, detail.Status)
	require.NotNil(t, detail.ProtocolStatus)
	assert.Equal(t, generated.ProtocolStatusPROVISIONING, detail.ProtocolStatus.State)
	assert.WithinDuration(t, t0, detail.ProtocolStatus.LastTransitionAt, 0)
	assert.Nil(t, detail.ProtocolStatus.RevocationReason)
	assert.Equal(t, "http://example.com/v2/agent/"+fqdn+"/status", detail.StatusUrl)
	assert.Equal(t, generated.ManagedModeDnsid, detail.Managed)
	assert.False(t, detail.DnsPublished, "nothing is published before the ISSUANCE is submitted")
	assert.WithinDuration(t, t0, detail.CreatedAt, 0)
	assert.WithinDuration(t, t0, detail.UpdatedAt, 0)
	assert.Equal(t, "example.test", detail.PublicationConfig.GovernanceId)
	assert.Equal(t, "https://"+fqdn+"/.well-known/jwks.json", detail.PublicationConfig.KuUrl)
	require.NotNil(t, detail.PublicationConfig.CapabilitiesUrl)
	assert.Equal(t, "https://alice.example.test/caps", *detail.PublicationConfig.CapabilitiesUrl)

	for _, absent := range []string{"revocation_reason", "revoked_at", "challenge", "challenge_expires_at"} {
		assert.NotContains(t, raw, absent, "a field this server does not have is absent, not empty")
	}
}

// TestGetAgentStatusChainHead: the status reports the agent's chain head
// with the index and lr a resubmit would answer, and chain_record_status
// named for the last entry still pending, or for the head once none is.
func TestGetAgentStatusChainHead(t *testing.T) {
	h, r, _ := issuanceServer(t, openTLog(t))
	prepared, lr := prepare(t, h)
	detail := agentStatus(t, h)
	assert.Nil(t, detail.ChainHead, "prepared")
	assert.Nil(t, detail.ChainRecordStatus, "prepared")
	assert.False(t, detail.DnsPublished, "prepared")
	entry := countersign(t, lr, prepared)
	resp, _ := postEntry(t, h, issuanceFQDN, "tlog/events", entry)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	detail = agentStatus(t, h)
	assert.Nil(t, detail.ChainHead)
	assert.Equal(t, "issuance_pending", record(detail))
	assert.True(t, detail.DnsPublished, "published from the journal write")
	runRegistry(t, r)
	waitAccepted(t, h)
	detail = agentStatus(t, h)
	assert.Equal(t, "active", record(detail))
	assert.True(t, detail.DnsPublished)
	resp, raw := postEntry(t, h, issuanceFQDN, "tlog/events", entry)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var accepted generated.SubmissionResult
	require.NoError(t, json.Unmarshal(raw, &accepted))
	require.NotNil(t, accepted.Index)
	require.NotNil(t, accepted.Lr)
	assert.Equal(t, generated.ChainHead{Type: generated.LogEventTypeISSUANCE, Index: *accepted.Index, EventId: eventID(t, lr, entry), Lr: *accepted.Lr}, *detail.ChainHead, "what a resubmit answers")

	t.Run("revoked after the 202", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		prepared, lr := prepare(t, h)
		resp, _ := postEntry(t, h, issuanceFQDN, "tlog/events", countersign(t, lr, prepared))
		require.Equal(t, http.StatusAccepted, resp.StatusCode)
		status, body := lifecycle(t, h, "cancel", "")
		require.Equalf(t, http.StatusConflict, status, "body: %s", body)
		assert.Contains(t, string(body), "issuance in progress")
		status, body = lifecycle(t, h, "revoke", `{"reason":"keyCompromise"}`)
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		assert.Contains(t, string(body), `"status":"REVOKED"`)
		detail := agentStatus(t, h)
		assert.Equal(t, generated.RegistryStatusREVOKED, detail.Status)
		require.NotNil(t, detail.ChainHead, "the revoke's walk appends both entries")
		assert.Equal(t, generated.LogEventTypeREVOCATION, detail.ChainHead.Type)
		assert.Equal(t, "revoked", record(detail))
	})
	t.Run("revoked after the 202 while the log fails", func(t *testing.T) {
		l := &flakyLog{Log: openTLog(t), appendErr: assert.AnError}
		h, _, _ := issuanceServer(t, l)
		prepared, lr := prepare(t, h)
		resp, _ := postEntry(t, h, issuanceFQDN, "tlog/events", countersign(t, lr, prepared))
		require.Equal(t, http.StatusAccepted, resp.StatusCode)
		status, body := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		detail := agentStatus(t, h)
		assert.Nil(t, detail.ChainHead)
		assert.Equal(t, "revocation_pending", record(detail), "the last queued entry names it")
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
		assert.Equal(t, "revocation_pending", record(detail))
	})
	t.Run("cancelled", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		status, body := lifecycle(t, h, "cancel", "")
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		detail := agentStatus(t, h)
		assert.Nil(t, detail.ChainHead)
		assert.Nil(t, detail.ChainRecordStatus, "a cancel writes no entry")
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

// TestGetAgentStatusKeyRotationPending: while a KEY_ROTATION is journaled
// and the log refuses it, the status says key_rotation_pending, keeps the
// ISSUANCE as the head with its event ID, and ku serves the old key.
func TestGetAgentStatusKeyRotationPending(t *testing.T) {
	l := &refusingLog{Log: openTLog(t)}
	h, r, _ := issuanceServer(t, l)
	activateAgent(t, h, r)
	issued := agentStatus(t, h).ChainHead
	l.refuse.Store(true)

	resp, body := postEntry(t, h, issuanceFQDN, "tlog/events", signedRotation(t, h, "ed25519-a-private", "ed25519-c-private", nil))
	require.Equalf(t, http.StatusAccepted, resp.StatusCode, "body: %s", body)
	detail := agentStatus(t, h)
	assert.Equal(t, "key_rotation_pending", record(detail))
	assert.Equal(t, generated.RegistryStatusREADY, detail.Status)
	require.NotNil(t, detail.ChainHead)
	assert.Equal(t, *issued, *detail.ChainHead, "the ISSUANCE stays the head")
	assert.NotEmpty(t, detail.ChainHead.EventId)
	agent, err := r.Get(context.Background(), issuanceFQDN)
	require.NoError(t, err)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), agent.OperationalKey.KID(), "ku serves the old key")
}

// record is the status's chain_record_status, empty when absent.
func record(detail generated.AgentDetail) string {
	if detail.ChainRecordStatus == nil {
		return ""
	}
	return string(*detail.ChainRecordStatus)
}

// TestGetAgentStatusAfterTransition drives the agent on through the store,
// the way step 5.3 will through the registry, and checks the times follow
// the transition. A revoked agent then carries its reason.
func TestGetAgentStatusAfterTransition(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	created := create(t, h, `{"domain":"alice.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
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
		detail, raw := decodeDetail(t, getStatus(t, h, fqdn))
		assert.Equal(t, generated.RegistryStatusREADY, detail.Status)
		require.NotNil(t, detail.ProtocolStatus)
		assert.Equal(t, generated.ProtocolStatusACTIVE, detail.ProtocolStatus.State)
		assert.WithinDuration(t, t1, detail.ProtocolStatus.LastTransitionAt, 0)
		assert.WithinDuration(t, t0, detail.CreatedAt, 0, "created_at does not move")
		assert.WithinDuration(t, t1, detail.UpdatedAt, 0, "updated_at follows the transition")
		assert.True(t, detail.DnsPublished)
		assert.NotContains(t, raw, "name", "no display name was given")
	})

	t2 := t1.Add(time.Minute)
	require.NoError(t, agent.Revoke("keyCompromise", t2))
	require.NoError(t, store.UpdateAgent(t.Context(), agent))

	t.Run("revoked", func(t *testing.T) {
		detail, _ := decodeDetail(t, getStatus(t, h, fqdn))
		assert.Equal(t, generated.RegistryStatusREVOKED, detail.Status)
		require.NotNil(t, detail.ProtocolStatus)
		assert.Equal(t, generated.ProtocolStatusREVOKED, detail.ProtocolStatus.State)
		require.NotNil(t, detail.ProtocolStatus.RevocationReason)
		assert.Equal(t, generated.ProtocolRevocationReasonKeyCompromise, *detail.ProtocolStatus.RevocationReason)
		require.NotNil(t, detail.RevocationReason)
		assert.Equal(t, "keyCompromise", *detail.RevocationReason)
		require.NotNil(t, detail.RevokedAt)
		assert.WithinDuration(t, t2, *detail.RevokedAt, 0)
		assert.WithinDuration(t, t2, detail.UpdatedAt, 0)
		assert.False(t, detail.DnsPublished, "a revoked agent's records are withdrawn")
	})
}

func TestGetAgentStatusRefusals(t *testing.T) {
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
			resp := getStatus(t, h, fqdn)
			defer resp.Body.Close()
			require.Equal(t, http.StatusNotFound, resp.StatusCode)
			body := decodeError(t, resp)
			assert.Equal(t, "not_found", body.Error)
			assert.Contains(t, body.Message, "no agent")
		})
	}
	t.Run("no authenticator", func(t *testing.T) {
		resp := getStatus(t, New(Deps{Registry: r}), "nobody.agents.example.test")
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})
	t.Run("no registry", func(t *testing.T) {
		resp := getStatus(t, New(Deps{Authenticator: anonymous}), "nobody.agents.example.test")
		defer resp.Body.Close()
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})
}

// TestGetAgentStatusWithSDK polls the status through dnsid-go's client, the
// way an SDK user waits for verification, and sees the 404 as the SDK
// reports it.
func TestGetAgentStatusWithSDK(t *testing.T) {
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
	_, raw := decodeDetail(t, getStatus(t, h, fqdn))
	assert.Equal(t, want, raw["created_at"])
	assert.Equal(t, want, raw["updated_at"])
	assert.Equal(t, want, raw["protocolStatus"].(map[string]any)["lastTransitionAt"])

	resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/v2/agent", nil))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"created_at":"`+want+`"`)
	assert.Contains(t, string(body), `"updated_at":"`+want+`"`)
}
