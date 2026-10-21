package scenarios_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

// createRequest is the registration body as the stub sees it.
type createRequest struct {
	Managed   *bool          `json:"managed"`
	Domain    string         `json:"domain"`
	PublicKey map[string]any `json:"public_key"`
}

// stubRegistrar answers POST /api/v1/agent with the given status and body
// and records the request it received.
func stubRegistrar(t *testing.T, status int, body string) (conformance.Target, *createRequest) {
	t.Helper()
	var got createRequest
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "application/json", r.Header.Get("Content-Type"))
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return conformance.Target{BaseURL: srv.URL, HTTPClient: srv.Client()}, &got
}

func runAgentRegister(t *testing.T, target conformance.Target) conformance.Result {
	t.Helper()
	r, err := conformance.Run(t.Context(), conformance.Options{
		Target:    target,
		Suites:    []conformance.Suite{conformance.SuiteCore},
		Scenarios: only(t, "agent-register"),
	})
	require.NoError(t, err)
	require.Len(t, r.Suites[0].Scenarios, 1)
	return r.Suites[0].Scenarios[0]
}

const created = `{"id":"a1b2.agents.test","domain":"a1b2.agents.test","domain_display":"a1b2.agents.test","status":"VERIFICATION","status_url":"http://registry.test/api/v1/agent/a1b2.agents.test/status","publication_config":{}}`

// TestAgentRegisterPasses checks the passing shape and that the runner
// played the agent: it asked for a managed agent, let the registry pick
// the name, and sent an Ed25519 public JWK.
func TestAgentRegisterPasses(t *testing.T) {
	target, got := stubRegistrar(t, http.StatusCreated, created)
	res := runAgentRegister(t, target)
	require.Equalf(t, conformance.Pass, res.Status, "steps: %+v", res.Steps)
	require.Len(t, res.Steps, 1)
	assert.Equal(t, "register", res.Steps[0].Name)
	assert.True(t, res.Required(), "agent-register is not tagged required")

	require.NotNil(t, got.Managed, "the request does not say managed")
	assert.True(t, *got.Managed)
	assert.Empty(t, got.Domain, "the runner should let the registry assign the name")
	assert.Equal(t, "OKP", got.PublicKey["kty"])
	assert.Equal(t, "Ed25519", got.PublicKey["crv"])
	assert.NotEmpty(t, got.PublicKey["x"])
	assert.NotContains(t, got.PublicKey, "d", "the request carries the private key")
}

func TestAgentRegisterFails(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
		detail string
	}{
		"not created":      {http.StatusOK, created, "HTTP 200"},
		"refused":          {http.StatusBadRequest, `{"error":"invalid_public_key","message":"no"}`, "invalid_public_key"},
		"refused, no body": {http.StatusInternalServerError, ``, "no error code"},
		"not json":         {http.StatusCreated, `created`, "not the expected JSON"},
		"no id":            {http.StatusCreated, `{"domain":"a.agents.test","status":"VERIFICATION","status_url":"u"}`, "no id"},
		"no domain":        {http.StatusCreated, `{"id":"x","status":"VERIFICATION","status_url":"u"}`, "no domain"},
		"wrong status":     {http.StatusCreated, `{"id":"x","domain":"a.agents.test","status":"READY","status_url":"u"}`, `status "READY"`},
		"no status_url":    {http.StatusCreated, `{"id":"x","domain":"a.agents.test","status":"VERIFICATION"}`, "no status_url"},
		"domain not normalized": {http.StatusCreated,
			`{"id":"x","domain":"A.agents.test.","status":"VERIFICATION","status_url":"u"}`, "normalized"},
		"domain not a name": {http.StatusCreated,
			`{"id":"x","domain":"not a name","status":"VERIFICATION","status_url":"u"}`, "not a valid name"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			target, _ := stubRegistrar(t, tc.status, tc.body)
			res := runAgentRegister(t, target)
			require.Equalf(t, conformance.Fail, res.Status, "steps: %+v", res.Steps)
			require.Len(t, res.Steps, 1)
			assert.Equal(t, "register", res.Steps[0].Name)
			assert.Contains(t, res.Steps[0].Detail, tc.detail)
		})
	}
}

// TestAgentRegisterPrecondition checks that a registry refusing with
// self_managed_disabled is reported as PRECONDITION, not FAIL.
func TestAgentRegisterPrecondition(t *testing.T) {
	target, _ := stubRegistrar(t, http.StatusForbidden, `{"error":"self_managed_disabled","message":"managed agents only"}`)
	res := runAgentRegister(t, target)
	assert.Equal(t, conformance.Precondition, res.Status)
	assert.Equal(t, "self_managed_disabled", res.PreconditionCode)
	assert.Contains(t, res.Steps[0].Detail, "managed agents only")
}

func TestAgentRegisterUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	res := runAgentRegister(t, conformance.Target{BaseURL: url})
	assert.Equal(t, conformance.Precondition, res.Status)
	assert.Equal(t, conformance.CodeTargetUnreachable, res.PreconditionCode)
}
