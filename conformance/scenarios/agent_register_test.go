package scenarios_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

// answer is one canned HTTP answer of the stub.
type answer struct {
	status int
	body   string
}

// The name the stub registers every agent under, and its passing answers:
// the registration, the status of the registered agent in PROVISIONING
// with a challenge that expires well after the test, and the status of any
// other agent.
const (
	stubFQDN = "a1b2.agents.test"
	created  = `{"id":"` + stubFQDN + `","domain":"` + stubFQDN + `","domain_display":"` + stubFQDN + `","status":"VERIFICATION","status_url":"http://registry.test/api/v1/agent/` + stubFQDN + `/status","publication_config":{}}`
	notFound = `{"error":"not_found","message":"no agent at this name"}`
)

func provisioning(expiresAt time.Time) string {
	return `{"id":"` + stubFQDN + `","domain":"` + stubFQDN + `","status":"VERIFICATION","protocolStatus":{"state":"PROVISIONING","lastTransitionAt":"2026-10-14T12:00:00Z"},` +
		`"challenge":"nonce","challenge_expires_at":"` + expiresAt.UTC().Format(time.RFC3339) + `","created_at":"2026-10-14T12:00:00Z","updated_at":"2026-10-14T12:00:00Z"}`
}

// stubRegistrar answers the two routes agent-register uses with canned
// answers and records the registration request. Zero fields take the
// passing answers.
type stubRegistrar struct {
	create  answer
	status  answer // the registered agent's status
	unknown answer // any other agent's status
	got     createRequest
}

func (s *stubRegistrar) target(t *testing.T) conformance.Target {
	t.Helper()
	if s.create.status == 0 {
		s.create = answer{http.StatusCreated, created}
	}
	if s.status.status == 0 {
		s.status = answer{http.StatusOK, provisioning(time.Now().Add(10 * time.Minute))}
	}
	if s.unknown.status == 0 {
		s.unknown = answer{http.StatusNotFound, notFound}
	}
	write := func(w http.ResponseWriter, a answer) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "application/json", r.Header.Get("Content-Type"))
		require.NoError(t, json.NewDecoder(r.Body).Decode(&s.got))
		write(w, s.create)
	})
	mux.HandleFunc("GET /api/v1/agent/{fqdn}/status", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") == stubFQDN {
			write(w, s.status)
			return
		}
		write(w, s.unknown)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return conformance.Target{BaseURL: srv.URL, HTTPClient: srv.Client()}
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

// TestAgentRegisterPasses checks the passing shape and that the runner
// played the agent: it asked for a managed agent, let the registry pick
// the name, sent an Ed25519 public JWK, and read the status back under
// the name it was given.
func TestAgentRegisterPasses(t *testing.T) {
	stub := &stubRegistrar{}
	res := runAgentRegister(t, stub.target(t))
	require.Equalf(t, conformance.Pass, res.Status, "steps: %+v", res.Steps)
	require.Len(t, res.Steps, 3)
	assert.Equal(t, "register", res.Steps[0].Name)
	assert.Equal(t, "status-provisioning", res.Steps[1].Name)
	assert.Equal(t, "status-unknown", res.Steps[2].Name)
	assert.True(t, res.Required(), "agent-register is not tagged required")

	got := stub.got
	require.NotNil(t, got.Managed, "the request does not say managed")
	assert.True(t, *got.Managed)
	assert.Empty(t, got.Domain, "the runner should let the registry assign the name")
	assert.Equal(t, "OKP", got.PublicKey["kty"])
	assert.Equal(t, "Ed25519", got.PublicKey["crv"])
	assert.NotEmpty(t, got.PublicKey["x"])
	assert.NotContains(t, got.PublicKey, "d", "the request carries the private key")
}

// TestAgentRegisterFails gives each step one wrong answer at a time and
// checks the scenario fails at that step with a detail naming the fault.
func TestAgentRegisterFails(t *testing.T) {
	base := provisioning(time.Now().Add(10 * time.Minute))
	expired := provisioning(time.Now().Add(-time.Minute))
	cases := map[string]struct {
		stub   stubRegistrar
		step   string
		detail string
	}{
		"not created":      {stubRegistrar{create: answer{http.StatusOK, created}}, "register", "HTTP 200"},
		"refused":          {stubRegistrar{create: answer{http.StatusBadRequest, `{"error":"invalid_public_key","message":"no"}`}}, "register", "invalid_public_key"},
		"refused, no body": {stubRegistrar{create: answer{http.StatusInternalServerError, ``}}, "register", "no error code"},
		"not json":         {stubRegistrar{create: answer{http.StatusCreated, `created`}}, "register", "not the expected JSON"},
		"no id":            {stubRegistrar{create: answer{http.StatusCreated, `{"domain":"a.agents.test","status":"VERIFICATION","status_url":"u"}`}}, "register", "no id"},
		"no domain":        {stubRegistrar{create: answer{http.StatusCreated, `{"id":"x","status":"VERIFICATION","status_url":"u"}`}}, "register", "no domain"},
		"wrong status":     {stubRegistrar{create: answer{http.StatusCreated, `{"id":"x","domain":"a.agents.test","status":"READY","status_url":"u"}`}}, "register", `status "READY"`},
		"no status_url":    {stubRegistrar{create: answer{http.StatusCreated, `{"id":"x","domain":"a.agents.test","status":"VERIFICATION"}`}}, "register", "no status_url"},
		"domain not normalized": {stubRegistrar{create: answer{http.StatusCreated,
			`{"id":"x","domain":"A.agents.test.","status":"VERIFICATION","status_url":"u"}`}}, "register", "normalized"},
		"domain not a name": {stubRegistrar{create: answer{http.StatusCreated,
			`{"id":"x","domain":"not a name","status":"VERIFICATION","status_url":"u"}`}}, "register", "not a valid name"},

		"status not found":    {stubRegistrar{status: answer{http.StatusNotFound, notFound}}, "status-provisioning", "HTTP 404 not_found"},
		"status not json":     {stubRegistrar{status: answer{http.StatusOK, `agent`}}, "status-provisioning", "not the expected JSON"},
		"status other id":     {stubRegistrar{status: answer{http.StatusOK, replace(base, `"id":"`+stubFQDN+`"`, `"id":"other"`)}}, "status-provisioning", `id "other"`},
		"status other domain": {stubRegistrar{status: answer{http.StatusOK, replace(base, `"domain":"`+stubFQDN+`"`, `"domain":"other.agents.test"`)}}, "status-provisioning", `domain "other.agents.test"`},
		"status wrong status": {stubRegistrar{status: answer{http.StatusOK, replace(base, `"status":"VERIFICATION"`, `"status":"READY"`)}}, "status-provisioning", `status "READY"`},
		"status no protocol":  {stubRegistrar{status: answer{http.StatusOK, replace(base, `"protocolStatus":{"state":"PROVISIONING","lastTransitionAt":"2026-10-14T12:00:00Z"},`, ``)}}, "status-provisioning", "no protocolStatus"},
		"status wrong state":  {stubRegistrar{status: answer{http.StatusOK, replace(base, `"state":"PROVISIONING"`, `"state":"ACTIVE"`)}}, "status-provisioning", `state "ACTIVE"`},
		"status no challenge": {stubRegistrar{status: answer{http.StatusOK, replace(base, `"challenge":"nonce",`, ``)}}, "status-provisioning", "no challenge"},
		"status no expiry":    {stubRegistrar{status: answer{http.StatusOK, replace(base, `"challenge_expires_at":"`, `"x":"`)}}, "status-provisioning", "no challenge_expires_at"},
		"status expired":      {stubRegistrar{status: answer{http.StatusOK, expired}}, "status-provisioning", "has passed"},
		"unknown found":       {stubRegistrar{unknown: answer{http.StatusOK, provisioning(time.Now().Add(time.Minute))}}, "status-unknown", "HTTP 200"},
		"unknown other code":  {stubRegistrar{unknown: answer{http.StatusNotFound, `{"error":"gone","message":"no"}`}}, "status-unknown", `code "gone"`},
		"unknown not json":    {stubRegistrar{unknown: answer{http.StatusNotFound, `missing`}}, "status-unknown", "not the expected JSON"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res := runAgentRegister(t, tc.stub.target(t))
			require.Equalf(t, conformance.Fail, res.Status, "steps: %+v", res.Steps)
			last := res.Steps[len(res.Steps)-1]
			assert.Equal(t, tc.step, last.Name)
			assert.Equal(t, conformance.Fail, last.Status)
			assert.Contains(t, last.Detail, tc.detail)
		})
	}
}

// replace swaps one substring of a fixture and fails loudly when the
// fixture does not contain it, so a test never passes by editing nothing.
func replace(s, old, new string) string {
	if !strings.Contains(s, old) {
		panic("fixture does not contain " + old)
	}
	return strings.Replace(s, old, new, 1)
}

// TestAgentRegisterPrecondition checks that a registry refusing with
// self_managed_disabled is reported as PRECONDITION, not FAIL.
func TestAgentRegisterPrecondition(t *testing.T) {
	stub := &stubRegistrar{create: answer{http.StatusForbidden, `{"error":"self_managed_disabled","message":"managed agents only"}`}}
	res := runAgentRegister(t, stub.target(t))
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
