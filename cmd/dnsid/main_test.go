package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dnsid-ai/server/client"
)

// The tests here exec the built dnsid binary against a dnsid-server built
// from the same tree, so they prove the command line, the environment
// variables, the output and the exit codes, not just the Go functions.
// Both binaries are built once per test process into a temporary
// directory; -short skips everything that needs them.

const (
	testZone     = "agents.example.test"
	testAdminKey = "test-admin-key-0123456789"
)

var (
	buildOnce sync.Once
	buildDir  string
	buildErr  error
)

// binaries builds dnsid and dnsid-server once and returns their paths.
func binaries(t *testing.T) (dnsid, server string) {
	t.Helper()
	if testing.Short() {
		t.Skip("builds and execs binaries; skipped with -short")
	}
	buildOnce.Do(func() {
		buildDir, buildErr = os.MkdirTemp("", "dnsid-cli-test-*")
		if buildErr != nil {
			return
		}
		cmd := exec.Command("go", "build", "-o", buildDir, ".", "../dnsid-server")
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = err
			buildDir = string(out)
		}
	})
	if buildErr != nil {
		t.Fatalf("building the binaries: %v\n%s", buildErr, buildDir)
	}
	return filepath.Join(buildDir, "dnsid"), filepath.Join(buildDir, "dnsid-server")
}

func TestMain(m *testing.M) {
	code := m.Run()
	if buildErr == nil && buildDir != "" {
		os.RemoveAll(buildDir)
	}
	os.Exit(code)
}

// startServer runs dnsid-server serve on a free port with the memory store
// and a known admin key, waits until it answers /health, and stops it when
// the test ends. It returns the registry's base URL.
func startServer(t *testing.T) string {
	t.Helper()
	_, serverBin := binaries(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, serverBin, "serve",
		"--listen", addr, "--zone", testZone, "--store", "memory",
		"--data", t.TempDir(), "--bootstrap-admin-key", testAdminKey)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("dnsid-server output:\n%s", logs.String())
		}
	})

	base := "http://" + addr
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(base + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return base
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("dnsid-server did not come up on %s:\n%s", addr, logs.String())
	return ""
}

// result is one dnsid invocation.
type result struct {
	stdout, stderr string
	code           int
}

// run execs dnsid with the given environment (on top of the test's own)
// and arguments and never fails the test itself; every assertion is the
// caller's.
func invoke(t *testing.T, env []string, args ...string) result {
	t.Helper()
	bin, _ := binaries(t)
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("running dnsid %v: %v", args, err)
		}
		code = exit.ExitCode()
	}
	t.Logf("dnsid %s -> %d\nstdout: %sstderr: %s", strings.Join(args, " "), code, stdout.String(), stderr.String())
	return result{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

// mustJSON decodes stdout into v and fails the test when it is not JSON.
func mustJSON(t *testing.T, r result, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(r.stdout), v); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, r.stdout)
	}
}

// TestLifecycle is the runner's agent-side path as shell invocations:
// register, read the status, answer the challenge, see READY, revoke, see
// REVOKED; then a second agent is retired. Everything the commands need
// comes from the environment, as a script would set it.
func TestLifecycle(t *testing.T) {
	base := startServer(t)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "agent.key.json")
	env := []string{"DNSID_REGISTRY=" + base, "DNSID_API_KEY=" + testAdminKey, "DNSID_KEY_FILE=" + keyFile}

	// register
	r := invoke(t, env, "register", "--json", "cli-test")
	if r.code != 0 {
		t.Fatalf("register exited %d: %s", r.code, r.stderr)
	}
	var reg registered
	mustJSON(t, r, &reg)
	fqdn := reg.Agent.Domain
	switch {
	case fqdn != "cli-test."+testZone:
		t.Fatalf("register: domain = %q, want cli-test.%s", fqdn, testZone)
	case reg.Agent.Status != "VERIFICATION", reg.Agent.ProtocolStatus.State != "PROVISIONING":
		t.Fatalf("register: status %q state %q, want VERIFICATION PROVISIONING", reg.Agent.Status, reg.Agent.ProtocolStatus.State)
	case reg.Agent.Challenge == "":
		t.Fatalf("register: no challenge in %s", r.stdout)
	case reg.KeyFile != keyFile:
		t.Fatalf("register: key_file = %q, want %q", reg.KeyFile, keyFile)
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatalf("register did not write the key file: %v", err)
	}

	// register again with the same key file is refused before any request
	r = invoke(t, env, "register", "cli-test-2")
	if r.code != 1 || !strings.Contains(r.stderr, keyFile) {
		t.Fatalf("register over an existing key file: exit %d, stderr %q; want 1 naming the file", r.code, r.stderr)
	}

	// status, plain text
	r = invoke(t, env, "status", fqdn)
	if r.code != 0 {
		t.Fatalf("status exited %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{fqdn, "VERIFICATION", "PROVISIONING", reg.Agent.Challenge} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status output lacks %q:\n%s", want, r.stdout)
		}
	}

	// challenge: sign the nonce with the key file and see READY
	r = invoke(t, env, "challenge", "--json", fqdn)
	if r.code != 0 {
		t.Fatalf("challenge exited %d: %s", r.code, r.stderr)
	}
	var detail client.AgentDetail
	mustJSON(t, r, &detail)
	if detail.Status != "READY" || detail.ProtocolStatus.State != "ACTIVE" {
		t.Fatalf("after challenge: status %q state %q, want READY ACTIVE", detail.Status, detail.ProtocolStatus.State)
	}

	// a second answer has nothing to sign
	r = invoke(t, env, "challenge", fqdn)
	if r.code != 1 || !strings.Contains(r.stderr, "no outstanding challenge") {
		t.Fatalf("challenge again: exit %d, stderr %q; want 1 and 'no outstanding challenge'", r.code, r.stderr)
	}

	r = invoke(t, env, "status", "--json", fqdn)
	if r.code != 0 {
		t.Fatalf("status exited %d: %s", r.code, r.stderr)
	}
	mustJSON(t, r, &detail)
	if detail.Status != "READY" {
		t.Fatalf("status after challenge: %q, want READY", detail.Status)
	}

	// events show the issuance
	r = invoke(t, env, "events", "--json", fqdn)
	if r.code != 0 {
		t.Fatalf("events exited %d: %s", r.code, r.stderr)
	}
	var events client.EventListResponse
	mustJSON(t, r, &events)
	var types []string
	for _, e := range events.Events {
		types = append(types, e.EventType)
	}
	if !slices.Contains(types, "ISSUANCE") {
		t.Fatalf("events after activation: %v, want ISSUANCE", types)
	}
	r = invoke(t, env, "events", fqdn)
	if r.code != 0 || !strings.Contains(r.stdout, "ISSUANCE") {
		t.Fatalf("events text: exit %d\n%s", r.code, r.stdout)
	}

	// revoke, see REVOKED
	r = invoke(t, env, "revoke", "--json", "--reason", "owner_request", fqdn)
	if r.code != 0 {
		t.Fatalf("revoke exited %d: %s", r.code, r.stderr)
	}
	var lifecycle client.LifecycleResponse
	mustJSON(t, r, &lifecycle)
	if lifecycle.Status != "REVOKED" {
		t.Fatalf("revoke: status %q, want REVOKED", lifecycle.Status)
	}
	r = invoke(t, env, "status", fqdn)
	if r.code != 0 || !strings.Contains(r.stdout, "REVOKED") || !strings.Contains(r.stdout, "cessationOfOperation") {
		t.Fatalf("status after revoke: exit %d\n%s", r.code, r.stdout)
	}

	// revoking again is the registry's refusal, reported with its code
	r = invoke(t, env, "revoke", fqdn)
	if r.code != 1 || !strings.Contains(r.stderr, "agent_revoked") {
		t.Fatalf("revoke again: exit %d, stderr %q; want 1 and agent_revoked", r.code, r.stderr)
	}
	r = invoke(t, env, "revoke", "--json", fqdn)
	var apiErr client.ErrorResponse
	mustJSON(t, r, &apiErr)
	if r.code != 1 || apiErr.Error != "agent_revoked" {
		t.Fatalf("revoke again --json: exit %d, stdout %q; want 1 and agent_revoked", r.code, r.stdout)
	}

	// a second agent, with the registry's choice of name, is retired
	keyFile2 := filepath.Join(dir, "second.key.json")
	env2 := []string{"DNSID_REGISTRY=" + base, "DNSID_API_KEY=" + testAdminKey}
	r = invoke(t, env2, "register", "--key-file", keyFile2, "--json")
	if r.code != 0 {
		t.Fatalf("second register exited %d: %s", r.code, r.stderr)
	}
	mustJSON(t, r, &reg)
	if !strings.HasSuffix(reg.Agent.Domain, "."+testZone) {
		t.Fatalf("second register: domain %q not under the zone", reg.Agent.Domain)
	}
	r = invoke(t, env2, "challenge", "--key-file", keyFile2, reg.Agent.Domain)
	if r.code != 0 || !strings.Contains(r.stdout, "READY") {
		t.Fatalf("second challenge: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = invoke(t, env2, "retire", "--json", reg.Agent.Domain)
	if r.code != 0 {
		t.Fatalf("retire exited %d: %s", r.code, r.stderr)
	}
	mustJSON(t, r, &lifecycle)
	if lifecycle.Status != "RETIRED" {
		t.Fatalf("retire: status %q, want RETIRED", lifecycle.Status)
	}
}

// TestExitCodes pins the four exit codes a script branches on.
func TestExitCodes(t *testing.T) {
	base := startServer(t)
	env := []string{"DNSID_REGISTRY=" + base, "DNSID_API_KEY=" + testAdminKey}

	// A closed port: nothing accepts the connection.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + ln.Addr().String()
	ln.Close()

	tests := map[string]struct {
		env    []string
		args   []string
		code   int
		stderr string
	}{
		"no command":          {env: env, args: nil, code: 64},
		"unknown command":     {env: env, args: []string{"frobnicate"}, code: 64},
		"status without fqdn": {env: env, args: []string{"status"}, code: 64, stderr: "FQDN"},
		"no registry":         {env: []string{"DNSID_REGISTRY=", "DNSID_API_KEY=" + testAdminKey}, args: []string{"status", "a." + testZone}, code: 64, stderr: "--registry"},
		"registry not a URL":  {env: env, args: []string{"--registry", "localhost:8080", "status", "a." + testZone}, code: 64, stderr: "--registry"},
		"unknown flag":        {env: env, args: []string{"status", "--bogus", "a." + testZone}, code: 64},
		"bad revoke reason":   {env: env, args: []string{"revoke", "--reason", "boredom", "a." + testZone}, code: 64, stderr: "--reason"},
		"unreachable":         {env: env, args: []string{"--registry", closed, "status", "a." + testZone}, code: 2, stderr: "cannot reach"},
		"unknown agent":       {env: env, args: []string{"status", "nobody." + testZone}, code: 1, stderr: "agent_not_found"},
		"no api key":          {env: []string{"DNSID_REGISTRY=" + base, "DNSID_API_KEY="}, args: []string{"status", "nobody." + testZone}, code: 1, stderr: "unauthenticated"},
		"missing key file":    {env: env, args: []string{"challenge", "--key-file", filepath.Join(t.TempDir(), "none.json"), "nobody." + testZone}, code: 1, stderr: "none.json"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			r := invoke(t, tt.env, tt.args...)
			if r.code != tt.code {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", r.code, tt.code, r.stdout, r.stderr)
			}
			if tt.stderr != "" && !strings.Contains(r.stderr, tt.stderr) {
				t.Fatalf("stderr %q does not mention %q", r.stderr, tt.stderr)
			}
		})
	}
}
