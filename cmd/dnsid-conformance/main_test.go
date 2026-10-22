package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stub is a registry that passes the core suite: health and version, and
// one agent at a fixed name that registers with whatever key the runner
// sends, hands out the challenge "nonce" while PROVISIONING, and
// activates on a signature by that key. With healthy false the health
// route answers 503, so the suite fails.
func stub(t *testing.T, healthy bool) string {
	t.Helper()
	const fqdn = "a.agents.test"
	var (
		mu       sync.Mutex
		key      ed25519.PublicKey
		answered bool
	)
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
			PublicKey struct {
				X string `json:"x"`
			} `json:"public_key"`
		}
		// assert and return, not require: the handler runs on the
		// server's goroutine, where FailNow is undefined.
		if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&req)) {
			refuse(w, http.StatusBadRequest, "bad_request")
			return
		}
		x, err := base64.RawURLEncoding.DecodeString(req.PublicKey.X)
		if !assert.NoError(t, err) {
			refuse(w, http.StatusBadRequest, "invalid_public_key")
			return
		}
		mu.Lock()
		key, answered = x, false
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"` + fqdn + `","domain":"` + fqdn + `","status":"VERIFICATION","status_url":"u"}`))
	})
	mux.HandleFunc("GET /api/v1/agent/{fqdn}/status", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != fqdn {
			refuse(w, http.StatusNotFound, "not_found")
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if answered {
			_, _ = fmt.Fprintf(w, `{"id":%q,"domain":%q,"status":"READY","protocolStatus":{"state":"ACTIVE"}}`, fqdn, fqdn)
			return
		}
		expires := time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = fmt.Fprintf(w, `{"id":%q,"domain":%q,"status":"VERIFICATION","protocolStatus":{"state":"PROVISIONING"},"challenge":"nonce","challenge_expires_at":%q}`, fqdn, fqdn, expires)
	})
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/challenge", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Nonce     *string `json:"nonce"`
			Signature string  `json:"signature"`
		}
		if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&req)) {
			refuse(w, http.StatusBadRequest, "bad_request")
			return
		}
		mu.Lock()
		defer mu.Unlock()
		sig, _ := base64.RawURLEncoding.DecodeString(req.Signature)
		switch {
		case r.PathValue("fqdn") != fqdn:
			refuse(w, http.StatusNotFound, "not_found")
		case req.Nonce == nil:
			refuse(w, http.StatusBadRequest, "bad_request")
		case answered && *req.Nonce == "nonce" && len(key) == ed25519.PublicKeySize && ed25519.Verify(key, []byte(*req.Nonce), sig):
			w.WriteHeader(http.StatusAccepted) // the accepted answer again
		case answered:
			refuse(w, http.StatusConflict, "agent_not_in_verification")
		case *req.Nonce != "nonce":
			refuse(w, http.StatusBadRequest, "challenge_not_found")
		case len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, []byte(*req.Nonce), sig):
			refuse(w, http.StatusBadRequest, "signature_verification_failed")
		default:
			answered = true
			w.WriteHeader(http.StatusAccepted)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func runArgs(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(t.Context(), append([]string{"dnsid-conformance"}, args...), &out, &errb)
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
		{"pass", []string{"--base-url", healthy, "--suite", "core"}, exitOK},
		{"pass release", []string{"--base-url", healthy, "--suite", "core", "--release"}, exitOK},
		{"fail", []string{"--base-url", broken, "--suite", "core"}, exitFail},
		{"unreachable", []string{"--base-url", downURL, "--suite", "core"}, exitUnreachable},
		{"unreachable with release", []string{"--base-url", downURL, "--suite", "core", "--release"}, exitUnreachable},
		{"skip is fine without release", []string{"--base-url", healthy, "--suite", "core", "--skip", "server-health"}, exitOK},
		{"skip fails release", []string{"--base-url", healthy, "--suite", "core", "--skip", "server-health", "--release"}, exitFail},
		{"unknown skip", []string{"--base-url", healthy, "--suite", "core", "--skip", "server-healt"}, exitUsage},
		{"no base url", []string{"--suite", "core"}, exitUsage},
		{"base url without scheme", []string{"--base-url", "localhost:8080"}, exitUsage},
		{"base url with wrong scheme", []string{"--base-url", "ftp://localhost:8080"}, exitUsage},
		{"unknown suite", []string{"--base-url", healthy, "--suite", "nope"}, exitUsage},
		{"unknown flag", []string{"--base-url", healthy, "--bogus"}, exitUsage},
		{"stray argument", []string{"--base-url", healthy, "extra"}, exitUsage},
		{"list needs no base url", []string{"--list"}, exitOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runArgs(t, tc.args...)
			assert.Equalf(t, tc.code, code, "exit code; stderr: %s", stderr)
		})
	}
}

func TestUsageErrorIsPrintedOnce(t *testing.T) {
	_, stdout, stderr := runArgs(t, "--bogus")
	assert.Equalf(t, 1, strings.Count(stderr, "bogus"), "times the usage error appears on stderr:\n%s", stderr)
	assert.NotContains(t, stderr, "USAGE:", "a usage error should not dump the help text")
	assert.Empty(t, stdout, "a usage error should not dump the help text")
}

func TestDuplicateSuiteRunsOnce(t *testing.T) {
	code, stdout, _ := runArgs(t, "--base-url", stub(t, true), "--suite", "core", "--suite", "core")
	assert.Equal(t, exitOK, code)
	assert.Equalf(t, 1, strings.Count(stdout, "server-health"), "times server-health appears in stdout:\n%s", stdout)
	assert.Contains(t, stdout, "3 passed,")
}

func TestInterruptedRunExits130(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out, errb bytes.Buffer
	code := run(ctx, []string{"dnsid-conformance", "--base-url", stub(t, true), "--suite", "core"}, &out, &errb)
	assert.Equal(t, exitInterrupted, code)
	assert.Contains(t, errb.String(), "interrupted")
}

func TestFormatsAndOutput(t *testing.T) {
	url := stub(t, true)

	t.Run("pretty by default", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core")
		assert.Equal(t, exitOK, code)
		assert.Truef(t, strings.HasPrefix(stdout, "dnsid-conformance target "), "stdout %q", stdout)
		assert.NotContains(t, stdout, "\x1b[")
		assert.Contains(t, stdout, "server-health    PASS")
		assert.Contains(t, stdout, "agent-register   PASS")
		assert.Contains(t, stdout, "agent-challenge  PASS")
		assert.Contains(t, stdout, "3 passed, 0 failed, 0 precondition, 0 skipped")
	})

	t.Run("json", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core", "--format", "json")
		require.Equal(t, exitOK, code)
		var report struct {
			Target string `json:"target"`
			Suites []struct {
				Scenarios []struct{ ID, Status string } `json:"scenarios"`
			} `json:"suites"`
		}
		require.NoErrorf(t, json.Unmarshal([]byte(stdout), &report), "stdout:\n%s", stdout)
		assert.Equal(t, url, report.Target)
		assert.Equal(t, "PASS", report.Suites[0].Scenarios[0].Status)
	})

	t.Run("markdown to a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "report.md")
		code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core", "--format", "markdown", "-o", path)
		md, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(md), "| `server-health` | PASS |")
		assert.Equal(t, exitOK, code)
		assert.Equal(t, fmt.Sprintf("report written to %q (%d B)\n", path, len(md)), stdout)
	})

	t.Run("unknown format", func(t *testing.T) {
		code, _, stderr := runArgs(t, "--base-url", url, "--suite", "core", "--format", "yaml")
		assert.Equal(t, exitUsage, code)
		assert.Contains(t, stderr, "unknown format")
	})

	t.Run("unwritable output", func(t *testing.T) {
		code, _, _ := runArgs(t, "--base-url", url, "--suite", "core", "--output", filepath.Join(t.TempDir(), "missing", "r.txt"))
		assert.Equal(t, exitFail, code)
	})
}

func TestList(t *testing.T) {
	t.Run("pretty", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list")
		assert.Equal(t, exitOK, code)
		assert.Contains(t, stdout, "core\n  server-health  required\n    health-ok, version-reported\n")
	})

	t.Run("filtered by suite", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list", "--suite", "auth")
		assert.Equal(t, exitOK, code)
		assert.NotContains(t, stdout, "server-health")
	})

	t.Run("json", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list", "--format", "json")
		require.Equal(t, exitOK, code)
		var list []struct {
			ID    string   `json:"id"`
			Suite string   `json:"suite"`
			Steps []string `json:"steps"`
		}
		require.NoErrorf(t, json.Unmarshal([]byte(stdout), &list), "stdout:\n%s", stdout)
		require.Len(t, list, 3)
		assert.Equal(t, "server-health", list[0].ID)
		assert.Equal(t, "core", list[0].Suite)
		assert.Len(t, list[0].Steps, 2)
		assert.Equal(t, "agent-register", list[1].ID)
		assert.Equal(t, []string{"register", "status-provisioning", "status-unknown"}, list[1].Steps)
		assert.Equal(t, "agent-challenge", list[2].ID)
		assert.Equal(t, []string{"register", "answer-wrong-nonce", "answer-without-nonce", "answer-wrong-key", "still-provisioning",
			"answer", "status-active", "replay", "answer-after-active", "challenge-unknown"}, list[2].Steps)
	})

	t.Run("markdown", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list", "--format", "markdown")
		assert.Equal(t, exitOK, code)
		assert.Contains(t, stdout, "| core | `server-health` | - | required | health-ok, version-reported |")
	})

	t.Run("to a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "list.txt")
		code, stdout, _ := runArgs(t, "--list", "--output", path)
		assert.Equal(t, exitOK, code)
		assert.Truef(t, strings.HasPrefix(stdout, "scenario list written to "), "stdout %q", stdout)
		assert.Contains(t, stdout, path)
		listed, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(listed), "server-health")
	})

	t.Run("unknown suite", func(t *testing.T) {
		code, _, _ := runArgs(t, "--list", "--suite", "nope")
		assert.Equal(t, exitUsage, code)
	})
}

func TestHumanSize(t *testing.T) {
	cases := []struct {
		n    int64
		want string
	}{
		{0, "0 B"},
		{999, "999 B"},
		{1000, "1.0 kB"},
		{1536, "1.5 kB"},
		{1_000_000, "1.0 MB"},
		{5_250_000, "5.2 MB"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			assert.Equalf(t, tc.want, humanSize(tc.n), "humanSize(%d)", tc.n)
		})
	}
}

func TestFlagsFromEnvironment(t *testing.T) {
	t.Setenv("DNSID_CONFORMANCE_BASE_URL", stub(t, false))
	t.Setenv("DNSID_CONFORMANCE_SUITE", "core")
	t.Setenv("DNSID_CONFORMANCE_FORMAT", "json")
	code, stdout, _ := runArgs(t)
	assert.Equal(t, exitFail, code)
	assert.Contains(t, stdout, `"status": "FAIL"`)
}
