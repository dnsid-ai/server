package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
	"github.com/dnsid-ai/server/sqlite"
)

var t0 = time.Date(2026, time.October, 14, 12, 0, 0, 0, time.UTC)

// newRegistry returns a registry over a memory store for the zone, with a
// fixed clock and randomness so names and nonces are known.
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
	r, err := registry.New(store, registry.Options{
		Zone:   zone,
		Entity: entity,
		Now:    now,
		Rand:   strings.NewReader(strings.Repeat("\xab", 1024)),
	})
	require.NoError(t, err)
	return r, store
}

// publicJWK is a fresh operational key as dnsid-go sends it.
func publicJWK(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(dnsid.GenerateEd25519KeyProvider().JWK())
	require.NoError(t, err)
	return raw
}

// create posts body to the create route and returns the response.
func create(t *testing.T, h http.Handler, body string, header ...string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent", strings.NewReader(body))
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
// with a challenge, and the URLs derived from the zone, the entity and
// the request.
func TestCreateAgent(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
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
	assert.Equal(t, "http://example.com/api/v1/agent/"+fqdn+"/status", created.StatusUrl, "the status URL is on the origin the caller used")
	require.NotNil(t, created.Name)
	assert.Equal(t, "Alice's agent", *created.Name)
	assert.Nil(t, created.OidcIssuerUrl)

	pc := created.PublicationConfig
	assert.Equal(t, dnsid.DefaultPublishProfile, pc.PublishProfile)
	assert.Equal(t, "example.test", pc.GovernanceId)
	assert.Equal(t, "https://"+fqdn+"/.well-known/jwks.json", pc.KuUrl)
	assert.Equal(t, "https://example.test/.well-known/dnsid/entity.jwks", pc.EkUrl)
	assert.Equal(t, "https://agents.example.test/.well-known/dnsid/status/"+fqdn, pc.StatusUrl)
	assert.Equal(t, "c2sp-tlog:https://agents.example.test/log", pc.LogRef)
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
	require.NotNil(t, agent.Challenge)
	assert.WithinDuration(t, t0.Add(registry.DefaultChallengeTTL), agent.Challenge.ExpiresAt, 0)
}

// TestCreateAgentMinimal sends what dnsid-go sends at the least: managed
// and a key. The name is absent from the answer, not empty.
func TestCreateAgentMinimal(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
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
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	key := string(publicJWK(t))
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
		{"key is ES256", `{"public_key":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}`, http.StatusBadRequest, "invalid_public_key", "not OKP"},
		{"domain outside the zone", `{"domain":"alice.example.test","public_key":` + key + `}`, http.StatusBadRequest, "domain_outside_zone", "agents.example.test"},
		{"domain is the zone", `{"domain":"agents.example.test","public_key":` + key + `}`, http.StatusBadRequest, "domain_outside_zone", "agents.example.test"},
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

	all, err := store.ListAgents(t.Context())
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
		resp := create(t, New(Deps{Authenticator: Anonymous{}}), `{"public_key":`+key+`}`)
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
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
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
	assert.Equal(t, "http://registry.example.test:8443/api/v1/agent/a.agents.example.test/status", statusURL(resp))

	resp = create(t, h, `{"domain":"b.agents.example.test","public_key":`+key+`}`, "Host", "registry.example.test", "X-Forwarded-Proto", "https, http")
	assert.Equal(t, "https://registry.example.test/api/v1/agent/b.agents.example.test/status", statusURL(resp))

	req := httptest.NewRequest(http.MethodPost, "https://registry.example.test/api/v1/agent", strings.NewReader(`{"domain":"c.agents.example.test","public_key":`+key+`}`))
	req.Header.Set("Content-Type", "application/json")
	assert.Equal(t, "https://registry.example.test/api/v1/agent/c.agents.example.test/status", statusURL(serve(t, h, req)))
}

// TestCreateAgentDisplayName checks that an internationalised name comes
// back in its Unicode form as domain_display and its ASCII form as domain.
func TestCreateAgentDisplayName(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	resp := create(t, h, `{"domain":"bücher.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var created generated.CreatedAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	assert.Equal(t, "xn--bcher-kva.agents.example.test", created.Domain)
	assert.Equal(t, "bücher.agents.example.test", created.DomainDisplay)
}

// TestCreateAgentWithSDK registers through dnsid-go's client, which
// checks the answer the way every SDK user will: the status, the identity
// and the publication configuration must satisfy it.
func TestCreateAgentWithSDK(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	srv := httptest.NewServer(New(Deps{Authenticator: Anonymous{}, Registry: r}))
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
	return serve(t, h, httptest.NewRequest(http.MethodGet, "/api/v1/agent/"+fqdn+"/status", nil))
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
// side: a registered agent reads back in PROVISIONING with its challenge,
// under the SDK's status name and the spec state, with the times the
// registry recorded, under any spelling of its name.
func TestGetAgentStatus(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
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
	assert.Empty(t, detail.Environment)
	assert.Equal(t, generated.RegistryStatusVERIFICATION, detail.Status)
	require.NotNil(t, detail.ProtocolStatus)
	assert.Equal(t, generated.ProtocolStatusPROVISIONING, detail.ProtocolStatus.State)
	assert.WithinDuration(t, t0, detail.ProtocolStatus.LastTransitionAt, 0)
	assert.Nil(t, detail.ProtocolStatus.RevocationReason)
	assert.Equal(t, "http://example.com/api/v1/agent/"+fqdn+"/status", detail.StatusUrl)
	assert.Equal(t, generated.ManagedModeDnsid, detail.Managed)
	assert.False(t, detail.DnsPublished)
	require.NotNil(t, detail.Challenge)
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 32)), *detail.Challenge)
	require.NotNil(t, detail.ChallengeExpiresAt)
	assert.WithinDuration(t, t0.Add(registry.DefaultChallengeTTL), *detail.ChallengeExpiresAt, 0)
	assert.WithinDuration(t, t0, detail.CreatedAt, 0)
	assert.WithinDuration(t, t0, detail.UpdatedAt, 0)
	assert.Equal(t, "example.test", detail.PublicationConfig.GovernanceId)
	assert.Equal(t, "https://"+fqdn+"/.well-known/jwks.json", detail.PublicationConfig.KuUrl)
	require.NotNil(t, detail.PublicationConfig.CapabilitiesUrl)
	assert.Equal(t, "https://alice.example.test/caps", *detail.PublicationConfig.CapabilitiesUrl)

	for _, absent := range []string{"serverStatus", "dns_published_at", "chain_record_status", "transaction_id",
		"revocation_reason", "revoked_at", "identity_record_expires_at", "identity_record_expiring", "error", "oidc_issuer_url"} {
		assert.NotContains(t, raw, absent, "a field this server does not have is absent, not empty")
	}
}

// TestGetAgentStatusExpiredChallenge: an agent nobody answered for stays
// PROVISIONING with its challenge, and the status reports that challenge
// with its past expiry unchanged. Nothing re-issues a challenge yet, so
// the expiry is how a client finds out. The agent is written through the
// store because the registry's clock is fixed.
func TestGetAgentStatusExpiredChallenge(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	const fqdn = "late.agents.example.test"
	registered := t0.Add(-2 * registry.DefaultChallengeTTL)
	agent := registry.NewAgent(fqdn, registered)
	require.NoError(t, agent.Transition(dnsidlog.AgentStateProvisioning, registered))
	stale := &registry.Challenge{Nonce: "stale", ExpiresAt: registered.Add(registry.DefaultChallengeTTL)}
	agent.Challenge = stale
	require.NoError(t, store.CreateAgent(t.Context(), agent))

	detail, _ := decodeDetail(t, getStatus(t, h, fqdn))
	assert.Equal(t, generated.RegistryStatusVERIFICATION, detail.Status)
	require.NotNil(t, detail.ProtocolStatus)
	assert.Equal(t, generated.ProtocolStatusPROVISIONING, detail.ProtocolStatus.State)
	require.NotNil(t, detail.Challenge)
	assert.Equal(t, "stale", *detail.Challenge)
	require.NotNil(t, detail.ChallengeExpiresAt)
	assert.WithinDuration(t, stale.ExpiresAt, *detail.ChallengeExpiresAt, 0)
	assert.True(t, detail.ChallengeExpiresAt.Before(t0), "the expiry is reported as it is")
}

// TestGetAgentStatusAfterTransition drives the agent on through the store,
// the way step 2.4 will through the registry, and checks the challenge
// fields are omitted, not emptied, and the times follow the transition.
// A revoked agent then carries its reason.
func TestGetAgentStatusAfterTransition(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	created := create(t, h, `{"domain":"alice.agents.example.test","public_key":`+string(publicJWK(t))+`}`)
	created.Body.Close()
	require.Equal(t, http.StatusCreated, created.StatusCode)
	const fqdn = "alice.agents.example.test"
	t1 := t0.Add(time.Minute)

	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	require.NoError(t, agent.Transition(dnsidlog.AgentStateVerifying, t1))
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t1))
	agent.Challenge = nil
	require.NoError(t, store.UpdateAgent(t.Context(), agent))

	t.Run("active", func(t *testing.T) {
		detail, raw := decodeDetail(t, getStatus(t, h, fqdn))
		assert.Equal(t, generated.RegistryStatusREADY, detail.Status)
		require.NotNil(t, detail.ProtocolStatus)
		assert.Equal(t, generated.ProtocolStatusACTIVE, detail.ProtocolStatus.State)
		assert.WithinDuration(t, t1, detail.ProtocolStatus.LastTransitionAt, 0)
		assert.WithinDuration(t, t0, detail.CreatedAt, 0, "created_at does not move")
		assert.WithinDuration(t, t1, detail.UpdatedAt, 0, "updated_at follows the transition")
		assert.NotContains(t, raw, "challenge")
		assert.NotContains(t, raw, "challenge_expires_at")
		assert.NotContains(t, raw, "name", "no display name was given")
	})

	t2 := t1.Add(time.Minute)
	require.NoError(t, agent.Revoke("keyCompromise", t2))
	require.NoError(t, store.UpdateAgent(t.Context(), agent))

	t.Run("revoked", func(t *testing.T) {
		detail, raw := decodeDetail(t, getStatus(t, h, fqdn))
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
		assert.NotContains(t, raw, "challenge")
	})
}

func TestGetAgentStatusRefusals(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})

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
		resp := getStatus(t, New(Deps{Authenticator: Anonymous{}}), "nobody.agents.example.test")
		defer resp.Body.Close()
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})
}

// TestGetAgentStatusWithSDK polls the status through dnsid-go's client, the
// way an SDK user waits for verification, and sees the 404 as the SDK
// reports it.
func TestGetAgentStatusWithSDK(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	srv := httptest.NewServer(New(Deps{Authenticator: Anonymous{}, Registry: r}))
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
	assert.NotEmpty(t, detail.Challenge)
	require.NotNil(t, detail.ChallengeExpiresAt)
	assert.WithinDuration(t, t0.Add(registry.DefaultChallengeTTL), *detail.ChallengeExpiresAt, 0)
	assert.WithinDuration(t, t0, detail.CreatedAt, 0)
	assert.Equal(t, created.PublicationConfig, detail.PublicationConfig, "the status reports the same publication configuration as the registration")

	_, err = client.GetAgentStatus(t.Context(), "nobody.agents.example.test")
	var apiErr *dnsid.RegistryAPIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusNotFound, apiErr.StatusCode)
	assert.Equal(t, "not_found", apiErr.Code)
}
