package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
	"github.com/dnsid-ai/server/sqlite"
	"github.com/dnsid-ai/server/testkeys"
)

// The agent the issuance tests register, under the ed25519-a key, and
// the Idempotency-Key they send.
const (
	issuanceFQDN = "abababababababab.agents.example.test"
	issuanceKey  = "issuance:" + issuanceFQDN
)

// issuanceServer is a server over a registry with a fresh entity key and
// the given log, with one agent registered in PROVISIONING.
func issuanceServer(t *testing.T, l *tessera.Log) (http.Handler, *registry.Registry, *sqlite.Store) {
	t.Helper()
	store, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	opts := registry.Options{
		Zone: "agents.example.test", Entity: "example.test", ExternalURL: "https://registry.example.test",
		Now: func() time.Time { return t0 }, Rand: strings.NewReader(strings.Repeat("\xab", 1024)),
	}
	if l != nil {
		opts.TransparencyLog = l
	}
	r, err := registry.New(store, opts)
	require.NoError(t, err)
	deps := Deps{Authenticator: Anonymous{}, Registry: r}
	if l != nil {
		deps.TransparencyLog = l
	}
	h := New(deps)
	require.Equal(t, issuanceFQDN, registerAgent(t, h))
	return h, r, store
}

// postEntry posts body to one of the agent's log write routes with the
// given Idempotency-Key, or none when key is empty, and returns the
// response with its body read, checked against the contract.
func postEntry(t *testing.T, h http.Handler, fqdn, route, key string, body []byte) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/"+fqdn+"/tlog/"+route, reader)
	req.Host = "registry.example.test"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp := serve(t, h, req)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, raw
}

// prepare asks the prepare route for the agent's entry and returns the
// bytes and the log reference, expecting 201.
func prepare(t *testing.T, h http.Handler) ([]byte, string) {
	t.Helper()
	resp, body := postEntry(t, h, issuanceFQDN, "issuance/prepare", issuanceKey, nil)
	require.Equalf(t, http.StatusCreated, resp.StatusCode, "body: %s", body)
	return body, resp.Header.Get("DNSID-Log-Reference")
}

func agentStatus(t *testing.T, h http.Handler) generated.AgentDetail {
	t.Helper()
	resp := serveOn(t, h, "registry.example.test", "/api/v1/agent/"+issuanceFQDN+"/status")
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var detail generated.AgentDetail
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&detail))
	return detail
}

// TestIssuanceRoutes: the prepare route answers the entity-signed entry
// under the record's log reference, keeps it on the agent without moving
// it, and replays it under the same key.
func TestIssuanceRoutes(t *testing.T) {
	l := openTLog(t)
	h, r, store := issuanceServer(t, l)

	resp, prepared := postEntry(t, h, issuanceFQDN, "issuance/prepare", issuanceKey, nil)
	require.Equalf(t, http.StatusCreated, resp.StatusCode, "body: %s", prepared)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	lr := resp.Header.Get("DNSID-Log-Reference")
	assert.Equal(t, agentStatus(t, h).PublicationConfig.LogRef, lr, "the entry is bound to the published log reference")
	client, err := c2sptlog.New(lr)
	require.NoError(t, err)
	event, err := client.ParsePreparedEvent(prepared)
	require.NoError(t, err, "dnsid-go accepts the body as a prepared entry")
	parsed, err := event.Event()
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.LogEventIssuance, parsed.Type)
	assert.Equal(t, issuanceFQDN, parsed.Domain)
	assert.Equal(t, "example.test", parsed.GovernanceID)
	assert.Equal(t, r.EntityKey().KID(), parsed.InitialEntityKid)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), parsed.InitialOperationalThumbprint)

	t.Run("prepare replays", func(t *testing.T) {
		resp, again := postEntry(t, h, issuanceFQDN, "issuance/prepare", issuanceKey, nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, prepared, again)
		assert.Equal(t, lr, resp.Header.Get("DNSID-Log-Reference"))
	})

	t.Run("the stored agent", func(t *testing.T) {
		agent, err := store.GetAgent(context.Background(), issuanceFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State, "preparing moves nothing")
		require.NotNil(t, agent.Issuance)
		assert.Equal(t, registry.IssuancePrepared, agent.Issuance.State)
		assert.Equal(t, prepared, agent.Issuance.Prepared)
	})
}

// TestIssuanceRoutesRefuse: every refusal of the prepare route, each
// with its status and code, each checked against the contract.
func TestIssuanceRoutesRefuse(t *testing.T) {
	fresh := func(t *testing.T) (http.Handler, *registry.Registry, *sqlite.Store) {
		t.Helper()
		h, r, store := issuanceServer(t, openTLog(t))
		prepare(t, h)
		return h, r, store
	}
	refused := func(t *testing.T, resp *http.Response, body []byte, status int, code string) {
		t.Helper()
		assert.Equalf(t, status, resp.StatusCode, "body: %s", body)
		assert.Equal(t, code, errorBody(t, body).Error)
	}

	t.Run("prepare", func(t *testing.T) {
		h, r, store := fresh(t)
		resp, body := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		refused(t, resp, body, http.StatusBadRequest, codeBadRequest)
		assert.Contains(t, errorBody(t, body).Message, "Idempotency-Key")
		resp, body = postEntry(t, h, issuanceFQDN, "issuance/prepare", strings.Repeat("k", 201), nil)
		refused(t, resp, body, http.StatusBadRequest, codeBadRequest)
		resp, body = postEntry(t, h, issuanceFQDN, "issuance/prepare", "other", nil)
		refused(t, resp, body, http.StatusConflict, codeIssuanceExists)
		resp, body = postEntry(t, h, "nobody.agents.example.test", "issuance/prepare", issuanceKey, nil)
		refused(t, resp, body, http.StatusNotFound, codeNotFound)
		resp, body = postEntry(t, h, "not%20a%20name", "issuance/prepare", issuanceKey, nil)
		refused(t, resp, body, http.StatusNotFound, codeNotFound)

		putInState(t, r, store, issuanceFQDN, dnsidlog.AgentStateRevoked)
		resp, body = postEntry(t, h, issuanceFQDN, "issuance/prepare", issuanceKey, nil)
		assert.Equalf(t, http.StatusOK, resp.StatusCode, "a replay answers whatever the state; body: %s", body)
		h2, r2, store2 := issuanceServer(t, openTLog(t))
		putInState(t, r2, store2, issuanceFQDN, dnsidlog.AgentStateActive)
		resp, body = postEntry(t, h2, issuanceFQDN, "issuance/prepare", issuanceKey, nil)
		refused(t, resp, body, http.StatusConflict, codeWrongState)
	})

	t.Run("no log", func(t *testing.T) {
		h, _, _ := issuanceServer(t, nil)
		resp, body := postEntry(t, h, issuanceFQDN, "issuance/prepare", issuanceKey, nil)
		refused(t, resp, body, http.StatusServiceUnavailable, codeTLogUnavailable)
	})

	t.Run("a principal is required", func(t *testing.T) {
		h := New(Deps{Registry: issuanceRegistryOnly(t)})
		resp, _ := postEntry(t, h, issuanceFQDN, "issuance/prepare", issuanceKey, nil)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("without a registry", func(t *testing.T) {
		h := New(Deps{Authenticator: Anonymous{}})
		resp, _ := postEntry(t, h, issuanceFQDN, "issuance/prepare", issuanceKey, nil)
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	})
}

// issuanceRegistryOnly is a registry with a log and no server, for the
// authentication check.
func issuanceRegistryOnly(t *testing.T) *registry.Registry {
	t.Helper()
	_, r, _ := issuanceServer(t, openTLog(t))
	return r
}
