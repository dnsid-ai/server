package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stub is a registry that passes the core suite: health, version, one
// agent at a fixed name in PROVISIONING whose registered key it serves as
// a JWKS with a kid and an alg, and 404 on any other host under its zone.
// With healthy false the health route answers 503.
func stub(t *testing.T, healthy bool) string {
	t.Helper()
	const zone = "agents.test"
	const fqdn = "a." + zone
	var key map[string]any // the registered key, as sent
	refuse := func(w http.ResponseWriter, status int, code string) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"error":%q,"message":"stub"}`, code)
	}
	mux := http.NewServeMux()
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
		var req struct {
			PublicKey map[string]any `json:"public_key"`
		}
		// assert and return, not require: the handler runs on the
		// server's goroutine, where FailNow is undefined.
		if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&req)) || !assert.NotEmpty(t, req.PublicKey["x"]) {
			refuse(w, http.StatusBadRequest, "invalid_public_key")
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
		_, _ = fmt.Fprintf(w, `{"id":%q,"domain":%q,"status":"VERIFICATION","protocolStatus":{"state":"PROVISIONING"},"publication_config":{"ku_url":"https://%s/.well-known/jwks.json"}}`, fqdn, fqdn, fqdn)
	})
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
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
		if strings.HasSuffix(r.Host, "."+zone) && r.Host != fqdn {
			refuse(w, http.StatusNotFound, "not_found")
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
		code, stdout, _ := runArgs(t, "--base-url", url)
		require.Equal(t, 0, code)
		assert.NotContains(t, stdout, "\x1b[")
		assert.Contains(t, stdout, "core\n  agent-jwks\n    jwks                 PASS\n    jwks-kid             PASS\n    host-unknown         PASS\n  agent-register\n    register             PASS\n")
		assert.Contains(t, stdout, "  server-health\n    health               PASS\n    version              PASS\n")
		assert.Contains(t, stdout, "\n8 passed, 0 failed, 0 skipped\n")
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
		code, stdout, _ := runArgs(t, "--base-url", url, "--format", "cucumber")
		require.Equal(t, 0, code)
		var features []struct {
			Name     string `json:"name"`
			Elements []struct {
				Name string `json:"name"`
			} `json:"elements"`
		}
		require.NoErrorf(t, json.Unmarshal([]byte(stdout), &features), "stdout:\n%s", stdout)
		require.Len(t, features, 3)
		assert.Equal(t, "agent-jwks", features[0].Name)
		assert.Len(t, features[0].Elements, 3)
		assert.Equal(t, "agent-register", features[1].Name)
		assert.Len(t, features[1].Elements, 3)
	})

	t.Run("dnsid-markdown beside dnsid-pretty", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "report.md")
		code, stdout, _ := runArgs(t, "--base-url", url, "--format", "dnsid-pretty,dnsid-markdown:"+path)
		require.Equal(t, 0, code)
		assert.Contains(t, stdout, "8 passed, 0 failed, 0 skipped")
		md, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(md), "8 scenarios: 8 passed, 0 failed, 0 skipped")
		assert.Contains(t, string(md), "| agent-register | registering with a key and no domain creates a managed agent | PASS | - | - |")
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
