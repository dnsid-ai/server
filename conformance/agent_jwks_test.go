package conformance_test

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const jwksTags = "@host-unknown"

// fixture returns the JWK under testdata/keys by file name. The runner
// imports nothing of the server's, so it keeps its own copies.
func fixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "keys", name+".json"))
	require.NoError(t, err)
	return strings.TrimSpace(string(raw))
}

// TestAgentJWKSPasses checks the passing shape of the two document
// scenarios and that the runner fetched where the status pointed: the
// document's path on the agent's host, sent as the Host header to the
// base URL. In the kid scenario the request carried no kid and the stub
// named the key, so a pass means the runner matched the key by
// thumbprint rather than by kid.
func TestAgentJWKSPasses(t *testing.T) {
	t.Run("jwks", func(t *testing.T) {
		stub := &stubRegistrar{}
		status, out := runCore(t, stub.target(t), "@jwks")
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "1 scenarios (1 passed)")
		assert.Equal(t, stubFQDN, stub.gotHost)
		assert.NotEmpty(t, stub.got.PublicKey["kid"], "dnsid-go sends a kid")
	})
	t.Run("jwks-kid", func(t *testing.T) {
		stub := &stubRegistrar{}
		status, out := runCore(t, stub.target(t), "@jwks-kid")
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "1 scenarios (1 passed)")
		assert.Equal(t, stubFQDN, stub.gotHost)
		assert.NotContains(t, stub.got.PublicKey, "kid", "the runner strips the kid before registering")
		assert.Equal(t, "OKP", stub.got.PublicKey["kty"], "the rest of the key is as dnsid-go sends it")
		assert.NotEmpty(t, stub.got.PublicKey["x"])
	})
}

// TestAgentJWKSFails gives the registry one wrong answer at a time and
// checks the run fails with a detail naming the fault. Each shape fails
// both document scenarios the same way, so one tag is enough.
func TestAgentJWKSFails(t *testing.T) {
	// A public key that is not the one the runner holds, for the shapes
	// where the registry serves the wrong key.
	otherKey := fixture(t, "rfc8037-public")
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"status not found":    {stubRegistrar{status: answer{http.StatusNotFound, notFound}}, "HTTP 404 not_found: no agent at this name, want 200"},
		"status not json":     {stubRegistrar{status: answer{http.StatusOK, `agent`}}, "not the expected JSON"},
		"no ku_url":           {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, `"publication_config":{"ku_url":"`+jwksURL+`"},`, ``)}}, "no publication_config.ku_url"},
		"empty ku_url":        {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, jwksURL, ``)}}, "no publication_config.ku_url"},
		"relative ku_url":     {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, jwksURL, jwksPath)}}, `"` + jwksPath + `" is not a URL the runner can fetch`},
		"ku_url without path": {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, jwksURL, "https://"+stubFQDN)}}, "GET https://" + stubFQDN + " returned HTTP 404"},
		"ku_url on another host": {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, jwksURL, "https://other."+stubZone+jwksPath)}},
			"GET https://other." + stubZone + jwksPath + " returned HTTP 404 not_found"},
		"document missing":         {stubRegistrar{jwks: answer{http.StatusNotFound, unknownHost}}, "returned HTTP 404 not_found: no agent is registered as this host, want 200"},
		"wrong content type":       {stubRegistrar{jwksContentType: "text/plain"}, `Content-Type "text/plain", want application/json`},
		"no content type":          {stubRegistrar{jwksContentType: " "}, `Content-Type "", want application/json`},
		"not json":                 {stubRegistrar{jwks: answer{http.StatusOK, `keys`}}, "not a JWKS"},
		"not a key set":            {stubRegistrar{jwks: answer{http.StatusOK, `{"kty":"OKP"}`}}, "0 signing keys, want exactly one"},
		"no keys":                  {stubRegistrar{jwks: answer{http.StatusOK, `{"keys":[]}`}}, "0 signing keys, want exactly one"},
		"two keys":                 {stubRegistrar{jwks: answer{http.StatusOK, `{"keys":[` + otherKey + `,` + replace(otherKey, `"kid":"rfc8037"`, `"kid":"second"`) + `]}`}}, "2 signing keys, want exactly one"},
		"other key":                {stubRegistrar{jwks: answer{http.StatusOK, `{"keys":[` + otherKey + `]}`}}, "want the registered key's"},
		"no kid":                   {stubRegistrar{jwksEdit: func(key map[string]any) { delete(key, "kid") }}, "a key with no kid"},
		"empty kid":                {stubRegistrar{jwksEdit: func(key map[string]any) { key["kid"] = "" }}, "a key with no kid"},
		"no alg":                   {stubRegistrar{jwksEdit: func(key map[string]any) { delete(key, "alg") }}, "a key with no alg"},
		"alg for another key type": {stubRegistrar{jwksEdit: func(key map[string]any) { key["alg"] = "ES256" }}, "not a JWKS"},
		"encryption key":           {stubRegistrar{jwksEdit: func(key map[string]any) { key["use"] = "enc" }}, "0 signing keys, want exactly one"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), "@jwks")
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, "1 scenarios (1 failed)")
		})
	}
}

// TestAgentJWKSNamesTheRequest checks that a failure names the request
// the way a reader can replay it: by the document's URL.
func TestAgentJWKSNamesTheRequest(t *testing.T) {
	stub := stubRegistrar{jwks: answer{http.StatusOK, `{"keys":[]}`}}
	_, out := runCore(t, stub.target(t), "@jwks-kid")
	assert.Contains(t, out, jwksURL+" returned 0 signing keys, want exactly one")
}

// TestAgentJWKSUnknownHostPasses checks the passing shape and that the
// runner asked the host it meant: a name under the zone of the agent it
// registered, sent as the Host header to the base URL.
func TestAgentJWKSUnknownHostPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), jwksTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
	assert.Equal(t, "no-such-agent."+stubZone, stub.gotHost)
}

// TestAgentJWKSUnknownHostFails gives the registry one wrong answer at a
// time and checks the run fails with a detail naming the fault.
func TestAgentJWKSUnknownHostFails(t *testing.T) {
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"host found":     {stubRegistrar{unknownHost: answer{http.StatusOK, `{"keys":[]}`}}, "HTTP 200, want 404"},
		"text not found": {stubRegistrar{unknownHost: answer{http.StatusNotFound, "404 page not found\n"}}, "not the expected JSON"},
		"other code":     {stubRegistrar{unknownHost: answer{http.StatusNotFound, `{"error":"gone","message":"no"}`}}, `code "gone"`},
		"no code":        {stubRegistrar{unknownHost: answer{http.StatusNotFound, `{"message":"no"}`}}, "no error code"},
		"domain has no zone": {stubRegistrar{create: answer{http.StatusCreated,
			`{"id":"solo","domain":"solo","status":"VERIFICATION","status_url":"u"}`}}, `"solo" has no zone`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), jwksTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, "1 scenarios (1 failed)")
		})
	}
}

// TestAgentJWKSUnknownHostNamesTheHost checks that a failure names the
// request the way a reader can replay it: the path and the host.
func TestAgentJWKSUnknownHostNamesTheHost(t *testing.T) {
	stub := stubRegistrar{unknownHost: answer{http.StatusOK, `{"keys":[]}`}}
	_, out := runCore(t, stub.target(t), jwksTags)
	assert.Contains(t, out, fmt.Sprintf("GET https://no-such-agent.%s/.well-known/jwks.json returned HTTP 200, want 404", stubZone))
}

// TestAgentJWKSHostPasses checks that every host spelling of the outline
// passes against a registry that routes hosts as a registry does, and
// that the runner asked the hosts it meant: the name with a port, in
// upper case, with a trailing dot, an IP literal and the zone apex.
func TestAgentJWKSHostPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), "@jwks-host")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "5 scenarios (5 passed)")
	for _, host := range []string{stubFQDN + ":443", strings.ToUpper(stubFQDN), stubFQDN + ".", "127.0.0.1", stubZone} {
		assert.Containsf(t, stub.hosts, host, "no request went to %q", host)
	}
}

// TestAgentJWKSHostFails gives the registry one wrong behaviour at a
// time and checks the rows that see it fail with a detail naming it.
func TestAgentJWKSHostFails(t *testing.T) {
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
		failed int
	}{
		"serves the document on every host": {stubRegistrar{anyHost: true}, "GET https://127.0.0.1/.well-known/jwks.json returned HTTP 200 with no error code in the body, want 404", 2},
		"serves it on one spelling only":    {stubRegistrar{exactHost: true}, "GET https://" + strings.ToUpper(stubFQDN) + jwksPath + " returned HTTP 404 not_found: no agent is registered as this host, want 200", 3},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), "@jwks-host")
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, fmt.Sprintf("5 scenarios (%d passed, %d failed)", 5-tc.failed, tc.failed))
		})
	}
}
