package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stub(t *testing.T, healthy bool) string {
	t.Helper()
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
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func runArgs(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(context.Background(), append([]string{"dnsid-conformance"}, args...), &out, &errb)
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
		{"no base url fails release", []string{"--suite", "core", "--release"}, exitFail},
		{"unknown suite", []string{"--base-url", healthy, "--suite", "nope"}, exitUsage},
		{"unknown flag", []string{"--base-url", healthy, "--bogus"}, exitUsage},
		{"stray argument", []string{"--base-url", healthy, "extra"}, exitUsage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runArgs(t, tc.args...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tc.code, stderr)
			}
		})
	}
}

func TestReportsGoWhereAsked(t *testing.T) {
	url := stub(t, true)
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "report.json")
	mdPath := filepath.Join(dir, "report.md")

	code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core", "--json", jsonPath, "--markdown", mdPath)
	if code != exitOK || stdout != "" {
		t.Fatalf("exit %d stdout %q", code, stdout)
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Target string `json:"target"`
		Suites []struct {
			Scenarios []struct{ ID, Status string } `json:"scenarios"`
		} `json:"suites"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.Target != url || report.Suites[0].Scenarios[0].Status != "PASS" {
		t.Fatalf("json report = %+v", report)
	}
	md, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "| `server-health` | PASS |") {
		t.Fatalf("markdown report:\n%s", md)
	}

	code, stdout, _ = runArgs(t, "--base-url", url, "--suite", "core")
	if code != exitOK || !strings.HasPrefix(stdout, "# DNSid conformance report") {
		t.Fatalf("default output: exit %d stdout %q", code, stdout)
	}

	code, stdout, _ = runArgs(t, "--base-url", url, "--suite", "core", "--json", "-")
	if code != exitOK || !strings.HasPrefix(stdout, "{") {
		t.Fatalf("json to stdout: exit %d stdout %q", code, stdout)
	}
}

func TestFlagsFromEnvironment(t *testing.T) {
	t.Setenv("DNSID_CONFORMANCE_BASE_URL", stub(t, false))
	t.Setenv("DNSID_CONFORMANCE_SUITE", "core")
	t.Setenv("DNSID_CONFORMANCE_JSON", "-")
	code, stdout, _ := runArgs(t)
	if code != exitFail || !strings.Contains(stdout, `"status": "FAIL"`) {
		t.Fatalf("exit %d stdout %s", code, stdout)
	}
}
