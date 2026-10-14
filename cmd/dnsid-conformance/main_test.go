package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

func TestFormatsAndOutput(t *testing.T) {
	url := stub(t, true)

	code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core")
	if code != exitOK || !strings.HasPrefix(stdout, "dnsid-conformance target ") || strings.Contains(stdout, "\x1b[") {
		t.Fatalf("default output: exit %d stdout %q", code, stdout)
	}
	if !strings.Contains(stdout, "server-health  PASS") || !strings.Contains(stdout, "1 passed, 0 failed, 0 precondition, 0 skipped") {
		t.Fatalf("pretty output:\n%s", stdout)
	}

	code, stdout, _ = runArgs(t, "--base-url", url, "--suite", "core", "--format", "json")
	var report struct {
		Target string `json:"target"`
		Suites []struct {
			Scenarios []struct{ ID, Status string } `json:"scenarios"`
		} `json:"suites"`
	}
	if code != exitOK {
		t.Fatalf("json: exit %d", code)
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("json: %v\n%s", err, stdout)
	}
	if report.Target != url || report.Suites[0].Scenarios[0].Status != "PASS" {
		t.Fatalf("json report = %+v", report)
	}

	path := filepath.Join(t.TempDir(), "report.md")
	code, stdout, _ = runArgs(t, "--base-url", url, "--suite", "core", "--format", "markdown", "-o", path)
	md, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "| `server-health` | PASS |") {
		t.Fatalf("markdown report:\n%s", md)
	}
	want := fmt.Sprintf("report written to %q (%d B)\n", path, len(md))
	if code != exitOK || stdout != want {
		t.Fatalf("markdown to file: exit %d stdout %q, want %q", code, stdout, want)
	}

	code, _, stderr := runArgs(t, "--base-url", url, "--suite", "core", "--format", "yaml")
	if code != exitUsage || !strings.Contains(stderr, "unknown format") {
		t.Fatalf("unknown format: exit %d stderr %q", code, stderr)
	}

	code, _, _ = runArgs(t, "--base-url", url, "--suite", "core", "--output", filepath.Join(t.TempDir(), "missing", "r.txt"))
	if code != exitFail {
		t.Fatalf("unwritable output: exit %d, want %d", code, exitFail)
	}
}

func TestList(t *testing.T) {
	code, stdout, _ := runArgs(t, "--list")
	if code != exitOK || !strings.Contains(stdout, "core\n  server-health  required\n    health-ok, version-reported\n") {
		t.Fatalf("list: exit %d stdout %q", code, stdout)
	}

	code, stdout, _ = runArgs(t, "--list", "--suite", "auth")
	if code != exitOK || strings.Contains(stdout, "server-health") {
		t.Fatalf("list auth: exit %d stdout %q", code, stdout)
	}

	code, stdout, _ = runArgs(t, "--list", "--format", "json")
	var list []struct {
		ID    string   `json:"id"`
		Suite string   `json:"suite"`
		Steps []string `json:"steps"`
	}
	if code != exitOK {
		t.Fatalf("list json: exit %d", code)
	}
	if err := json.Unmarshal([]byte(stdout), &list); err != nil {
		t.Fatalf("list json: %v\n%s", err, stdout)
	}
	if len(list) != 1 || list[0].ID != "server-health" || list[0].Suite != "core" || len(list[0].Steps) != 2 {
		t.Fatalf("list json = %+v", list)
	}

	code, stdout, _ = runArgs(t, "--list", "--format", "markdown")
	if code != exitOK || !strings.Contains(stdout, "| core | `server-health` | - | required | health-ok, version-reported |") {
		t.Fatalf("list markdown: exit %d stdout %q", code, stdout)
	}

	path := filepath.Join(t.TempDir(), "list.txt")
	code, stdout, _ = runArgs(t, "--list", "--output", path)
	if code != exitOK || !strings.HasPrefix(stdout, "scenario list written to ") || !strings.Contains(stdout, path) {
		t.Fatalf("list to file: exit %d stdout %q", code, stdout)
	}
	if listed, err := os.ReadFile(path); err != nil || !strings.Contains(string(listed), "server-health") {
		t.Fatalf("list file = %q, %v", listed, err)
	}

	if code, _, _ = runArgs(t, "--list", "--suite", "nope"); code != exitUsage {
		t.Fatalf("list unknown suite: exit %d", code)
	}
}

func TestHumanSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 999: "999 B", 1024: "1.0 kB", 1536: "1.5 kB", 1 << 20: "1.0 MB", 5 << 20: "5.0 MB"} {
		if got := humanSize(n); got != want {
			t.Errorf("humanSize(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestFlagsFromEnvironment(t *testing.T) {
	t.Setenv("DNSID_CONFORMANCE_BASE_URL", stub(t, false))
	t.Setenv("DNSID_CONFORMANCE_SUITE", "core")
	t.Setenv("DNSID_CONFORMANCE_FORMAT", "json")
	code, stdout, _ := runArgs(t)
	if code != exitFail || !strings.Contains(stdout, `"status": "FAIL"`) {
		t.Fatalf("exit %d stdout %s", code, stdout)
	}
}
