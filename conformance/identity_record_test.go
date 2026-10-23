package conformance_test

import (
	"net/http"
	"testing"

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
