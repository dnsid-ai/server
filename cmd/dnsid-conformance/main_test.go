package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/edwards25519"
	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The stub's zone and the name it registers every agent under.
const (
	zone = "agents.test"
	fqdn = "a." + zone
)

// refuseRegistration judges a registration body the way the registry
// does: 0 to create the agent, 400 for a body it cannot use and 403 for
// a self-managed agent, so the malformed-registration outline passes.
func refuseRegistration(raw []byte) int {
	var req struct {
		Managed         *bool           `json:"managed"`
		Domain          string          `json:"domain"`
		CapabilitiesURL string          `json:"capabilities_url"`
		PublicKey       json.RawMessage `json:"public_key"`
	}
	if json.Unmarshal(raw, &req) != nil {
		return http.StatusBadRequest
	}
	if req.Managed != nil && !*req.Managed {
		return http.StatusForbidden
	}
	if name, err := dnsid.NormalizeFQDN(req.Domain); req.Domain != "" && (err != nil || !strings.HasSuffix(name, "."+zone)) {
		return http.StatusBadRequest
	}
	if u, err := url.Parse(req.CapabilitiesURL); req.CapabilitiesURL != "" && (err != nil || u.Scheme != "https" || u.Fragment != "") {
		return http.StatusBadRequest
	}
	key, err := jwk.ParseKey(req.PublicKey)
	if err != nil {
		return http.StatusBadRequest
	}
	okp, ok := key.(jwk.OKPPublicKey)
	crv, _ := okp.Crv()
	use, _ := key.KeyUsage()
	var pub ed25519.PublicKey
	if !ok || crv != jwa.Ed25519() || (use != "" && use != string(jwk.ForSignature)) || jwk.Export(key, &pub) != nil {
		return http.StatusBadRequest
	}
	point, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil || !bytes.Equal(point.Bytes(), pub) || new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return http.StatusBadRequest
	}
	return 0
}

// agentHost returns host as a registry looks it up: in lower case
// without its port or trailing dot.
func agentHost(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// entityKey is the entity key the stub serves, a public Ed25519 JWK that
// is not the one the runner registers: the RFC 8037 key, whose private
// half entityPrivate reads from the runner's copy of the test keys.
const entityKey = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"rfc8037","alg":"EdDSA"}`

func entityPrivate(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "testdata", "keys", "rfc8037-private.json"))
	require.NoError(t, err)
	var key struct {
		D string `json:"d"`
	}
	require.NoError(t, json.Unmarshal(raw, &key))
	seed, err := base64.RawURLEncoding.DecodeString(key.D)
	require.NoError(t, err)
	return ed25519.NewKeyFromSeed(seed)
}

// stubRecord is the stub's _dnsid record for its one agent, unsigned,
// and stubTXT the same signed by the entity key as a TXT value.
func stubRecord() *dnsid.TXTRecord {
	return &dnsid.TXTRecord{
		Version:      dnsid.DefaultPublishProfile,
		GovernanceID: zone,
		EntityKeyURI: "https://" + zone + "/.well-known/dnsid/entity.jwks",
		KeyURI:       "https://" + fqdn + "/.well-known/jwks.json",
		StatusURI:    "https://" + zone + "/.well-known/dnsid/status/" + fqdn,
		LogRef:       "c2sp-tlog:https://" + zone + "/log",
	}
}

func stubTXT(t *testing.T) string {
	t.Helper()
	rec := stubRecord()
	sig := ed25519.Sign(entityPrivate(t), rec.CanonicalContent())
	value, err := rec.WithSignature(base64.RawURLEncoding.EncodeToString(sig)).MarshalTXT()
	require.NoError(t, err)
	return value
}

// stub is a registry that passes the core suite: health, version, one
// agent at a fixed name in PROVISIONING with its records published,
// whose registered key it serves as a JWKS with a kid and an alg on
// every spelling of its name, the entity key and the status document on
// the zone, the agent's record and its signature by that key with the
// address record beside it, and refusal of the malformed registrations.
// Every other host reaches the API. With healthy false the health route
// answers 503.
func stub(t *testing.T, healthy bool) string {
	t.Helper()
	var key map[string]any // the registered key, as sent
	refuse := func(w http.ResponseWriter, status int, code string) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"error":%q,"message":"stub"}`, code)
	}
	mux, docs := http.NewServeMux(), http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		if !healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"version":"test"}`))
	})
	mux.HandleFunc("POST /api/v1/agent", func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		// assert and return, not require: the handler runs on the
		// server's goroutine, where FailNow is undefined.
		if !assert.NoError(t, err) {
			refuse(w, http.StatusBadRequest, "bad_request")
			return
		}
		if status := refuseRegistration(raw); status != 0 {
			refuse(w, status, "bad_request")
			return
		}
		var req struct {
			PublicKey map[string]any `json:"public_key"`
		}
		if !assert.NoError(t, json.Unmarshal(raw, &req)) {
			refuse(w, http.StatusBadRequest, "bad_request")
			return
		}
		key = req.PublicKey
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"` + fqdn + `","domain":"` + fqdn + `","status":"VERIFICATION","status_url":"u"}`))
	})
	mux.HandleFunc("GET /api/v1/agent/{fqdn}/status", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != fqdn {
			refuse(w, http.StatusNotFound, "not_found")
			return
		}
		rec := stubRecord()
		_, _ = fmt.Fprintf(w, `{"id":%q,"domain":%q,"status":"VERIFICATION","protocolStatus":{"state":"PROVISIONING"},"dns_published":true,"publication_config":{"publish_profile":%q,"ku_url":%q,"ek_url":%q,"governance_id":%q,"status_url":%q,"log_ref":%q}}`,
			fqdn, fqdn, rec.Version, rec.KeyURI, rec.EntityKeyURI, rec.GovernanceID, rec.StatusURI, rec.LogRef)
	})
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/record", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != fqdn {
			refuse(w, http.StatusNotFound, "not_found")
			return
		}
		rec := stubRecord()
		_ = json.NewEncoder(w).Encode(map[string]any{"fqdn": fqdn, "signingKid": "rfc8037", "canonicalContent": string(rec.CanonicalContent()), "tags": dnsid.Tags(rec)})
	})
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/signature", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != fqdn {
			refuse(w, http.StatusNotFound, "not_found")
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"fqdn": fqdn, "status": "publishing", "records": []map[string]any{
			{"name": "_dnsid." + fqdn + ".", "type": "TXT", "ttl": 300, "value": stubTXT(t)},
			{"name": fqdn + ".", "type": "A", "ttl": 300, "value": "192.0.2.10"},
		}})
	})
	mux.HandleFunc("GET /.well-known/dnsid/entity.jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[` + entityKey + `]}`))
	})
	mux.HandleFunc("GET /.well-known/dnsid/status/{fqdn}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != fqdn {
			refuse(w, http.StatusNotFound, "not_found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"PROVISIONING","lastTransitionAt":"2026-10-14T12:00:00Z"}`))
	})
	docs.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		served := make(map[string]any, len(key)+2)
		for k, v := range key {
			served[k] = v
		}
		if kid, _ := served["kid"].(string); kid == "" {
			x, _ := served["x"].(string)
			sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
			served["kid"] = base64.RawURLEncoding.EncodeToString(sum[:])
		}
		if _, ok := served["alg"]; !ok {
			served["alg"] = "EdDSA"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{served}})
	})
	byHost := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if agentHost(r.Host) == fqdn {
			docs.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(byHost)
	t.Cleanup(srv.Close)
	return srv.URL
}

func runArgs(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(append([]string{"--no-colors"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

func TestExitCodes(t *testing.T) {
	healthy := stub(t, true)
	broken := stub(t, false)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()

	cases := []struct {
		name string
		args []string
		code int
	}{
		{"pass", []string{"--base-url", healthy}, 0},
		{"pass one suite", []string{"--base-url", healthy, "core"}, 0},
		{"pass one scenario", []string{"--base-url", healthy, "--tags", "@health"}, 0},
		{"fail", []string{"--base-url", broken}, 1},
		{"unreachable", []string{"--base-url", downURL}, 1},
		{"no base url", []string{"core"}, exitUsage},
		{"base url without scheme", []string{"--base-url", "localhost:8080"}, exitUsage},
		{"base url with wrong scheme", []string{"--base-url", "ftp://localhost:8080"}, exitUsage},
		{"unknown suite", []string{"--base-url", healthy, "nope"}, exitUsage},
		{"suite without scenarios", []string{"--base-url", healthy, "auth"}, exitUsage},
		{"unknown flag", []string{"--base-url", healthy, "--bogus"}, exitUsage},
		{"definitions need no base url", []string{"--definitions"}, 0},
		{"version", []string{"--version"}, 0},
		{"help", []string{"--help"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runArgs(t, tc.args...)
			assert.Equalf(t, tc.code, code, "exit code; stderr: %s", stderr)
		})
	}
}

func TestReport(t *testing.T) {
	url := stub(t, true)

	t.Run("dnsid-pretty by default", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--apex-zone", fqdn)
		require.Equal(t, 0, code)
		assert.NotContains(t, stdout, "\x1b[")
		assert.Contains(t, stdout, "core\n  agent-jwks\n    jwks                                                    PASS\n    jwks-kid                                                PASS\n    jwks-host: with a port                                  PASS\n")
		assert.Contains(t, stdout, "    jwks-host: the zone apex                                PASS\n  agent-register\n    register                                                PASS\n")
		assert.Contains(t, stdout, "    register-malformed: a private key                       PASS\n")
		assert.Contains(t, stdout, "  server-health\n    health                                                  PASS\n    version                                                 PASS\n  status-service\n    status-service                                          PASS\n    status-service-unknown                                  PASS\n")
		assert.Contains(t, stdout, "\n37 passed, 0 failed, 0 skipped\n")
	})

	t.Run("the apex scenarios are skipped without --apex-zone", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url)
		require.Equal(t, 0, code)
		assert.Contains(t, stdout, "35 passed, 0 failed, 2 skipped")
	})

	t.Run("colour unless --no-colors", func(t *testing.T) {
		var out, errb bytes.Buffer
		code := run([]string{"--base-url", url, "--tags", "@health"}, &out, &errb)
		require.Equal(t, 0, code)
		assert.Contains(t, out.String(), "\x1b[32mPASS")
	})

	t.Run("a failure names the step and the fault", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", stub(t, false), "--tags", "@health")
		require.Equal(t, 1, code)
		assert.Contains(t, stdout, "health  FAIL  the registry answers 200 with: GET /health returned HTTP 503")
		assert.Contains(t, stdout, "\n0 passed, 1 failed, 0 skipped\n")
	})

	t.Run("godog's pretty lists the steps", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--format", "pretty", "--tags", "@health")
		require.Equal(t, 0, code)
		assert.Contains(t, stdout, "When the runner reads /health")
		assert.Contains(t, stdout, "1 scenarios (1 passed)")
	})

	t.Run("cucumber json", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--apex-zone", fqdn, "--format", "cucumber")
		require.Equal(t, 0, code)
		var features []struct {
			Name     string `json:"name"`
			Elements []struct {
				Name string `json:"name"`
			} `json:"elements"`
		}
		require.NoErrorf(t, json.Unmarshal([]byte(stdout), &features), "stdout:\n%s", stdout)
		require.Len(t, features, 5)
		assert.Equal(t, "agent-jwks", features[0].Name)
		assert.Len(t, features[0].Elements, 7, "two scenarios and the five rows of the host outline")
		assert.Equal(t, "agent-register", features[1].Name)
		assert.Len(t, features[1].Elements, 22, "six scenarios and the sixteen rows of the malformed outline")
		assert.Equal(t, "identity-record", features[2].Name)
		assert.Len(t, features[2].Elements, 4, "the entity key, record, signature and republish scenarios")
		assert.Equal(t, "status-service", features[4].Name)
		assert.Len(t, features[4].Elements, 2)
	})

	t.Run("dnsid-markdown beside dnsid-pretty", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "report.md")
		code, stdout, _ := runArgs(t, "--base-url", url, "--apex-zone", fqdn, "--format", "dnsid-pretty,dnsid-markdown:"+path)
		require.Equal(t, 0, code)
		assert.Contains(t, stdout, "37 passed, 0 failed, 0 skipped")
		md, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(md), "37 scenarios: 37 passed, 0 failed, 0 skipped")
		assert.Contains(t, string(md), "| agent-register | registering with a key and no domain creates a managed agent | PASS | - | - |")
		assert.Contains(t, string(md), "| agent-register | a malformed registration is refused: a private key | PASS | - | - |")
	})

	t.Run("definitions list the sentences", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--definitions")
		require.Equal(t, 0, code)
		assert.Contains(t, stdout, "the registry answers (\\d+) with:")
	})

	t.Run("usage error is printed once", func(t *testing.T) {
		_, stdout, stderr := runArgs(t, "--bogus")
		assert.Equalf(t, 1, strings.Count(stderr, "bogus"), "stderr:\n%s", stderr)
		assert.Empty(t, stdout)
	})
}
