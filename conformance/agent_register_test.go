package conformance_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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

// answer is one canned HTTP answer of the stub.
type answer struct {
	status int
	body   string
}

// The name the stub registers every agent under, its zone, the path of
// its operational key document, and the passing answers.
const (
	stubZone     = "agents.test"
	stubFQDN     = "a1b2." + stubZone
	jwksPath     = "/.well-known/jwks.json"
	jwksURL      = "https://" + stubFQDN + jwksPath
	created      = `{"id":"` + stubFQDN + `","domain":"` + stubFQDN + `","domain_display":"` + stubFQDN + `","status":"VERIFICATION","status_url":"http://registry.test/api/v1/agent/` + stubFQDN + `/status","publication_config":{}}`
	notFound     = `{"error":"not_found","message":"no agent at this name"}`
	unknownHost  = `{"error":"not_found","message":"no agent is registered as this host"}`
	provisioning = `{"id":"` + stubFQDN + `","domain":"` + stubFQDN + `","status":"VERIFICATION","protocolStatus":{"state":"PROVISIONING","lastTransitionAt":"2026-10-14T12:00:00Z"},` +
		`"publication_config":{"ku_url":"` + jwksURL + `"},"created_at":"2026-10-14T12:00:00Z","updated_at":"2026-10-14T12:00:00Z"}`
	badRequest = `{"error":"bad_request","message":"the body is not the request shape"}`
)

// stubRegistrar answers the routes agent-register and agent-jwks use
// with canned answers, routing a host under its zone the way a registry
// does, and records the last registration and the last agent host asked
// for. Zero fields take the passing answers, the operational key document
// being the registered key completed with a kid and an alg; jwks replaces
// it, jwksEdit changes the key first and jwksContentType replaces its
// Content-Type.
type stubRegistrar struct {
	create          answer
	status          answer // the registered agent's status
	unknown         answer // any other agent's status
	unknownHost     answer // a request on a host under the zone that names no agent
	jwks            answer // the operational key document, built from the registered key when zero
	jwksEdit        func(key map[string]any)
	jwksContentType string
	got             createRequest
	gotHost         string // the last host under the zone a request came in on
}

// servedJWKS is the operational key document the stub serves for the
// registered key: the JWK as sent, with its RFC 7638 thumbprint as kid
// and EdDSA as alg when it carried none, as the registry completes it.
func (s *stubRegistrar) servedJWKS() (string, error) {
	key := make(map[string]any, len(s.got.PublicKey)+2)
	for k, v := range s.got.PublicKey {
		key[k] = v
	}
	if kid, _ := key["kid"].(string); kid == "" {
		x, _ := key["x"].(string)
		sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
		key["kid"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if _, ok := key["alg"]; !ok {
		key["alg"] = "EdDSA"
	}
	if s.jwksEdit != nil {
		s.jwksEdit(key)
	}
	doc, err := json.Marshal(map[string]any{"keys": []any{key}})
	return string(doc), err
}

func (s *stubRegistrar) target(t *testing.T) conformance.Target {
	t.Helper()
	if s.create.status == 0 {
		s.create = answer{http.StatusCreated, created}
	}
	if s.status.status == 0 {
		s.status = answer{http.StatusOK, provisioning}
	}
	if s.unknown.status == 0 {
		s.unknown = answer{http.StatusNotFound, notFound}
	}
	if s.unknownHost.status == 0 {
		s.unknownHost = answer{http.StatusNotFound, unknownHost}
	}
	if s.jwksContentType == "" {
		s.jwksContentType = "application/json"
	}
	write := func(w http.ResponseWriter, a answer) {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}
	mux := http.NewServeMux()
	byHost := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.Host, "."+stubZone) {
			mux.ServeHTTP(w, r)
			return
		}
		s.gotHost = r.Host
		if r.Host != stubFQDN {
			write(w, s.unknownHost)
			return
		}
		mux.ServeHTTP(w, r) // the agent's own documents land here in step 3.2
	})
	// The handlers assert and return rather than require: they run on the
	// server's goroutine, where FailNow is undefined.
	mux.HandleFunc("POST /api/v1/agent", func(w http.ResponseWriter, r *http.Request) {
		if !assert.Equal(t, "application/json", r.Header.Get("Content-Type")) ||
			!assert.NoError(t, json.NewDecoder(r.Body).Decode(&s.got)) {
			write(w, answer{http.StatusBadRequest, badRequest})
			return
		}
		write(w, s.create)
	})
	mux.HandleFunc("GET /api/v1/agent/{fqdn}/status", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != stubFQDN {
			write(w, s.unknown)
			return
		}
		write(w, s.status)
	})
	mux.HandleFunc("GET "+jwksPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", s.jwksContentType)
		if s.jwks.status != 0 {
			write(w, s.jwks)
			return
		}
		doc, err := s.servedJWKS()
		if !assert.NoError(t, err) {
			write(w, answer{http.StatusInternalServerError, `{"error":"internal","message":"stub"}`})
			return
		}
		write(w, answer{http.StatusOK, doc})
	})
	srv := httptest.NewServer(byHost)
	t.Cleanup(srv.Close)
	return conformance.Target{BaseURL: srv.URL, HTTPClient: srv.Client()}
}

const registerTags = "@register,@status-provisioning,@status-unknown"

// TestAgentRegisterPasses checks the passing shape and that the runner
// played the agent: it asked for a managed agent, let the registry pick
// the name, sent an Ed25519 public JWK, and read the status back under
// the name it was given.
func TestAgentRegisterPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), registerTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "3 scenarios (3 passed)")
	assert.Contains(t, out, "the runner holds a fresh operational key", "the Background should run")

	req := stub.got
	require.NotNil(t, req.Managed, "the request does not say managed")
	assert.True(t, *req.Managed)
	assert.Empty(t, req.Domain, "the runner should let the registry assign the name")
	assert.Equal(t, "OKP", req.PublicKey["kty"])
	assert.Equal(t, "Ed25519", req.PublicKey["crv"])
	assert.NotEmpty(t, req.PublicKey["x"])
	assert.NotContains(t, req.PublicKey, "d", "the request carries the private key")
}

// TestAgentRegisterFails gives the registry one wrong answer at a time
// and checks the run fails with a detail naming the fault, while the
// scenarios that do not read that answer still pass.
func TestAgentRegisterFails(t *testing.T) {
	base := provisioning
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
		passed int
	}{
		"not created":      {stubRegistrar{create: answer{http.StatusOK, created}}, "HTTP 200", 1},
		"refused":          {stubRegistrar{create: answer{http.StatusBadRequest, `{"error":"invalid_public_key","message":"no"}`}}, "invalid_public_key", 1},
		"refused, no body": {stubRegistrar{create: answer{http.StatusInternalServerError, ``}}, "no error code", 1},
		"not json":         {stubRegistrar{create: answer{http.StatusCreated, `created`}}, "not the expected JSON", 1},
		"no id":            {stubRegistrar{create: answer{http.StatusCreated, `{"domain":"a.agents.test","status":"VERIFICATION","status_url":"u"}`}}, "no id", 1},
		"no domain":        {stubRegistrar{create: answer{http.StatusCreated, `{"id":"x","status":"VERIFICATION","status_url":"u"}`}}, "no domain", 1},
		"wrong status":     {stubRegistrar{create: answer{http.StatusCreated, `{"id":"x","domain":"a.agents.test","status":"READY","status_url":"u"}`}}, `status "READY"`, 1},
		"no status_url":    {stubRegistrar{create: answer{http.StatusCreated, `{"id":"x","domain":"a.agents.test","status":"VERIFICATION"}`}}, "no status_url", 1},
		"domain not normalized": {stubRegistrar{create: answer{http.StatusCreated,
			`{"id":"x","domain":"A.agents.test.","status":"VERIFICATION","status_url":"u"}`}}, "normalized", 1},
		"domain not a name": {stubRegistrar{create: answer{http.StatusCreated,
			`{"id":"x","domain":"not a name","status":"VERIFICATION","status_url":"u"}`}}, "not a valid name", 1},

		"status not found":    {stubRegistrar{status: answer{http.StatusNotFound, notFound}}, "HTTP 404 not_found", 2},
		"status not json":     {stubRegistrar{status: answer{http.StatusOK, `agent`}}, "not the expected JSON", 2},
		"status other id":     {stubRegistrar{status: answer{http.StatusOK, replace(base, `"id":"`+stubFQDN+`"`, `"id":"other"`)}}, `id "other"`, 2},
		"status other domain": {stubRegistrar{status: answer{http.StatusOK, replace(base, `"domain":"`+stubFQDN+`"`, `"domain":"other.agents.test"`)}}, `domain "other.agents.test"`, 2},
		"status wrong status": {stubRegistrar{status: answer{http.StatusOK, replace(base, `"status":"VERIFICATION"`, `"status":"READY"`)}}, `status "READY"`, 2},
		"status no protocol":  {stubRegistrar{status: answer{http.StatusOK, replace(base, `"protocolStatus":{"state":"PROVISIONING","lastTransitionAt":"2026-10-14T12:00:00Z"},`, ``)}}, "no protocolStatus", 2},
		"status wrong state":  {stubRegistrar{status: answer{http.StatusOK, replace(base, `"state":"PROVISIONING"`, `"state":"ACTIVE"`)}}, `state "ACTIVE"`, 2},
		"unknown found":       {stubRegistrar{unknown: answer{http.StatusOK, provisioning}}, "HTTP 200", 2},
		"unknown other code":  {stubRegistrar{unknown: answer{http.StatusNotFound, `{"error":"gone","message":"no"}`}}, `code "gone"`, 2},
		"unknown not json":    {stubRegistrar{unknown: answer{http.StatusNotFound, `missing`}}, "not the expected JSON", 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), registerTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, fmt.Sprintf("3 scenarios (%d passed, %d failed)", tc.passed, 3-tc.passed))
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
// self_managed_disabled skips the rest of the scenario that registers
// and of the one whose Given registers, and fails neither. godog counts
// a scenario with skipped steps as passed; the steps line shows them.
func TestAgentRegisterPrecondition(t *testing.T) {
	stub := &stubRegistrar{create: answer{http.StatusForbidden, `{"error":"self_managed_disabled","message":"managed agents only"}`}}
	status, out := runCore(t, stub.target(t), registerTags)
	assert.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "3 scenarios (3 passed)")
	assert.Contains(t, out, "10 steps (6 passed, 4 skipped)")
}
