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
		{"log url without scheme", []string{"--base-url", healthy, "--suite", "core", "--log-url", "localhost:8080/log"}, exitUsage},
		{"log url with query", []string{"--base-url", healthy, "--suite", "core", "--log-url", "http://localhost:8080/log?x=1"}, exitUsage},
		{"log url accepted", []string{"--base-url", healthy, "--suite", "core", "--log-url", "http://localhost:8080/log/"}, exitOK},
		{"unknown suite", []string{"--base-url", healthy, "--suite", "nope"}, exitUsage},
		{"unknown flag", []string{"--base-url", healthy, "--bogus"}, exitUsage},
		{"stray argument", []string{"--base-url", healthy, "extra"}, exitUsage},
		{"list needs no base url", []string{"--list"}, exitOK},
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

func TestUsageErrorIsPrintedOnce(t *testing.T) {
	_, stdout, stderr := runArgs(t, "--bogus")
	if n := strings.Count(stderr, "bogus"); n != 1 {
		t.Fatalf("the usage error appears %d times on stderr, want 1:\n%s", n, stderr)
	}
	if strings.Contains(stderr, "USAGE:") || stdout != "" {
		t.Fatalf("a usage error should not dump the help text; stdout %q stderr %q", stdout, stderr)
	}
}

func TestDuplicateSuiteRunsOnce(t *testing.T) {
	code, stdout, _ := runArgs(t, "--base-url", stub(t, true), "--suite", "core", "--suite", "core")
	if code != exitOK || strings.Count(stdout, "server-health") != 1 || !strings.Contains(stdout, "1 passed,") {
		t.Fatalf("exit %d stdout:\n%s", code, stdout)
	}
}

func TestInterruptedRunExits130(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out, errb bytes.Buffer
	code := run(ctx, []string{"dnsid-conformance", "--base-url", stub(t, true), "--suite", "core"}, &out, &errb)
	if code != exitInterrupted || !strings.Contains(errb.String(), "interrupted") {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
}

func TestFormatsAndOutput(t *testing.T) {
	url := stub(t, true)

	t.Run("pretty by default", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core")
		if code != exitOK || !strings.HasPrefix(stdout, "dnsid-conformance target ") || strings.Contains(stdout, "\x1b[") {
			t.Fatalf("exit %d stdout %q", code, stdout)
		}
		if !strings.Contains(stdout, "server-health  PASS") || !strings.Contains(stdout, "1 passed, 0 failed, 0 precondition, 0 skipped") {
			t.Fatalf("pretty output:\n%s", stdout)
		}
	})

	t.Run("json", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core", "--format", "json")
		if code != exitOK {
			t.Fatalf("exit %d", code)
		}
		var report struct {
			Target string `json:"target"`
			Suites []struct {
				Scenarios []struct{ ID, Status string } `json:"scenarios"`
			} `json:"suites"`
		}
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("%v\n%s", err, stdout)
		}
		if report.Target != url || report.Suites[0].Scenarios[0].Status != "PASS" {
			t.Fatalf("report = %+v", report)
		}
	})

	t.Run("markdown to a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "report.md")
		code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core", "--format", "markdown", "-o", path)
		md, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(md), "| `server-health` | PASS |") {
			t.Fatalf("markdown report:\n%s", md)
		}
		want := fmt.Sprintf("report written to %q (%d B)\n", path, len(md))
		if code != exitOK || stdout != want {
			t.Fatalf("exit %d stdout %q, want %q", code, stdout, want)
		}
	})

	t.Run("unknown format", func(t *testing.T) {
		code, _, stderr := runArgs(t, "--base-url", url, "--suite", "core", "--format", "yaml")
		if code != exitUsage || !strings.Contains(stderr, "unknown format") {
			t.Fatalf("exit %d stderr %q", code, stderr)
		}
	})

	t.Run("unwritable output", func(t *testing.T) {
		code, _, _ := runArgs(t, "--base-url", url, "--suite", "core", "--output", filepath.Join(t.TempDir(), "missing", "r.txt"))
		if code != exitFail {
			t.Fatalf("exit %d, want %d", code, exitFail)
		}
	})
}

func TestList(t *testing.T) {
	t.Run("pretty", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list")
		if code != exitOK || !strings.Contains(stdout, "core\n  server-health  required\n    health-ok, version-reported\n") {
			t.Fatalf("exit %d stdout %q", code, stdout)
		}
	})

	t.Run("filtered by suite", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list", "--suite", "auth")
		if code != exitOK || strings.Contains(stdout, "server-health") {
			t.Fatalf("exit %d stdout %q", code, stdout)
		}
	})

	t.Run("json", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list", "--suite", "core", "--format", "json")
		if code != exitOK {
			t.Fatalf("exit %d", code)
		}
		var list []struct {
			ID    string   `json:"id"`
			Suite string   `json:"suite"`
			Steps []string `json:"steps"`
		}
		if err := json.Unmarshal([]byte(stdout), &list); err != nil {
			t.Fatalf("%v\n%s", err, stdout)
		}
		if len(list) != 1 || list[0].ID != "server-health" || list[0].Suite != "core" || len(list[0].Steps) != 2 {
			t.Fatalf("list = %+v", list)
		}
	})

	t.Run("markdown", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list", "--format", "markdown")
		if code != exitOK || !strings.Contains(stdout, "| core | `server-health` | - | required | health-ok, version-reported |") {
			t.Fatalf("exit %d stdout %q", code, stdout)
		}
	})

	t.Run("to a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "list.txt")
		code, stdout, _ := runArgs(t, "--list", "--output", path)
		if code != exitOK || !strings.HasPrefix(stdout, "scenario list written to ") || !strings.Contains(stdout, path) {
			t.Fatalf("exit %d stdout %q", code, stdout)
		}
		if listed, err := os.ReadFile(path); err != nil || !strings.Contains(string(listed), "server-health") {
			t.Fatalf("list file = %q, %v", listed, err)
		}
	})

	t.Run("unknown suite", func(t *testing.T) {
		if code, _, _ := runArgs(t, "--list", "--suite", "nope"); code != exitUsage {
			t.Fatalf("exit %d", code)
		}
	})
}

func TestResolveLogURL(t *testing.T) {
	cases := []struct {
		raw, baseURL, want string
		wantErr            bool
	}{
		{"", "http://localhost:8080", "http://localhost:8080/log", false},
		{"", "http://localhost:8080/", "http://localhost:8080/log", false},
		{"https://log.example/log", "http://localhost:8080", "https://log.example/log", false},
		{"https://log.example/log/", "http://localhost:8080", "https://log.example/log", false},
		{"https://log.example", "http://localhost:8080", "https://log.example", false},
		{"log.example/log", "http://localhost:8080", "", true},
		{"ftp://log.example/log", "http://localhost:8080", "", true},
		{"https://log.example/log#x", "http://localhost:8080", "", true},
	}
	for _, tc := range cases {
		got, err := resolveLogURL(tc.raw, tc.baseURL)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("resolveLogURL(%q, %q) = %q, %v; want %q, err %v", tc.raw, tc.baseURL, got, err, tc.want, tc.wantErr)
		}
	}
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
			if got := humanSize(tc.n); got != tc.want {
				t.Fatalf("humanSize(%d) = %q, want %q", tc.n, got, tc.want)
			}
		})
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
