package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	sdkconfig "github.com/dnsid-ai/dnsid-go/config"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// The test here execs the built dnsid-devenv against a dnsid-server and a
// dnsid-conformance built from the same tree, and uses dnsid-go the way an
// application does: configured from env's exports alone. It is the step's
// done-when. -short skips it.

var (
	buildOnce sync.Once
	buildDir  string
	buildErr  error
)

// binaries builds the three commands once into one directory, so up finds
// dnsid-server beside dnsid-devenv, and returns that directory.
func binaries(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds and execs binaries; skipped with -short")
	}
	buildOnce.Do(func() {
		buildDir, buildErr = os.MkdirTemp("", "dnsid-devenv-test-*")
		if buildErr != nil {
			return
		}
		cmd := exec.Command("go", "build", "-o", buildDir, ".", "../dnsid-server", "../dnsid-conformance")
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = err
			buildDir = string(out)
		}
	})
	if buildErr != nil {
		t.Fatalf("building the binaries: %v\n%s", buildErr, buildDir)
	}
	return buildDir
}

func TestMain(m *testing.M) {
	code := m.Run()
	if buildErr == nil && buildDir != "" {
		os.RemoveAll(buildDir)
	}
	os.Exit(code)
}

// devenv runs one dnsid-devenv command against the state directory and
// returns its output and exit code.
func devenv(t *testing.T, state string, args ...string) (stdout string, code int) {
	t.Helper()
	bin := filepath.Join(binaries(t), "dnsid-devenv")
	cmd := exec.Command(bin, append([]string{"--state", state}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("running dnsid-devenv %v: %v", args, err)
		}
		code = exit.ExitCode()
	}
	t.Logf("dnsid-devenv %s -> %d\n%s%s", strings.Join(args, " "), code, out.String(), errb.String())
	return out.String(), code
}

// parseEnv reads env's exports back into a map.
func parseEnv(t *testing.T, out string) map[string]string {
	t.Helper()
	vars := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimPrefix(sc.Text(), "export ")
		name, quoted, ok := strings.Cut(line, "=")
		if !ok || !strings.HasPrefix(quoted, "'") || !strings.HasSuffix(quoted, "'") {
			t.Fatalf("env line %q is not export NAME='value'", sc.Text())
		}
		vars[name] = strings.ReplaceAll(quoted[1:len(quoted)-1], `'\''`, "'")
	}
	return vars
}

// sdk is dnsid-go configured from the exports: a registry client and a
// verification-only identity manager, both through the private CA and
// the resolver. logs is the log trust the manager verifies lifecycle
// bindings with. nil means none, which makes every verification fail at
// the log step, after the record, the keys and the status have passed.
func sdk(t *testing.T, vars map[string]string, logs *dnsidlog.LogRegistry) (*dnsid.HTTPRegistryClient, *dnsid.IdentityManager) {
	t.Helper()
	getenv := func(name string) string { return vars[name] }
	loaded, err := sdkconfig.LoadEnvironment(getenv)
	if err != nil {
		t.Fatalf("the exports do not load as SDK configuration: %v", err)
	}
	httpClient, err := dnsid.CreateDnsidHTTPClient(loaded.Dnsid.Transport)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := sdkconfig.RegistryClientFromEnvironment(getenv, dnsid.WithRegistryHTTPClient(httpClient))
	if err != nil {
		t.Fatalf("registry client from the exports: %v", err)
	}
	manager, err := sdkconfig.IdentityManagerFromEnvironment(t.Context(), getenv, dnsid.Config{}, sdkconfig.Dependencies{LogRegistry: logs})
	if err != nil {
		t.Fatalf("identity manager from the exports: %v", err)
	}
	return registry, manager
}

// issuedLog is the log trust the test verifies with until the server
// writes ISSUANCE entries into its log (step 7.3) and publishes a
// checkpoint the SDK accepts. It is a reader that vouches for the
// lifecycle binding of every agent and fails everything else, as the
// SDK's own NoopLogReader does. It stands in for the log alone; the
// record, the keys and the status document still come from the
// environment.
func issuedLog(t *testing.T) *dnsidlog.LogRegistry {
	t.Helper()
	logs := dnsidlog.NewLogRegistry()
	if err := logs.Register("c2sp-tlog", func(lr string) dnsidlog.LogReader {
		return issuedReader{NoopLogReader: dnsidlog.NoopLogReader{Method: "c2sp-tlog"}}
	}); err != nil {
		t.Fatal(err)
	}
	return logs
}

type issuedReader struct{ dnsidlog.NoopLogReader }

func (issuedReader) VerifyBilateralBinding(context.Context, dnsidlog.BilateralBindingInput) (dnsidlog.BilateralBinding, error) {
	return dnsidlog.BilateralBinding{Timestamp: time.Now()}, nil
}

func (issuedReader) VerifyOperationalContinuity(context.Context, string, string, string) error {
	return nil
}

// lookupTXT reads the record through the resolver env named.
func lookupTXT(t *testing.T, server, name string) []string {
	t.Helper()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server)
	}}
	values, err := resolver.LookupTXT(t.Context(), name+".")
	if err != nil {
		t.Fatalf("TXT %s through %s: %v", name, server, err)
	}
	return values
}

// TestDevenv is the done-when. After up, an agent registers and verifies
// with dnsid-go's standard client through the resolver and the private
// CA. The spec and core suites pass through the runner on the exports
// alone. After down and up the same agent verifies again with no new
// record or event.
func TestDevenv(t *testing.T) {
	bin := binaries(t)
	state := filepath.Join(t.TempDir(), "state")
	if out, code := devenv(t, state, "up", "--https-listen", "127.0.0.1:0", "--resolver-listen", "127.0.0.1:0"); code != 0 {
		t.Fatalf("up exited %d:\n%s", code, out)
	}
	t.Cleanup(func() {
		if out, code := devenv(t, state, "down"); code != 0 {
			t.Errorf("down exited %d:\n%s", code, out)
		}
	})
	out, code := devenv(t, state, "env")
	if code != 0 {
		t.Fatalf("env exited %d", code)
	}
	vars := parseEnv(t, out)
	for _, name := range []string{"DNSID_REGISTRY_URL", "DNSID_API_KEY", "DNSID_DNS_SERVER", "DNSID_CA_BUNDLE", "DNSID_PRIVATE_HOSTS", "DNSID_CONFORMANCE_BASE_URL", "DNSID_CONFORMANCE_API_KEY", "DNSID_CONFORMANCE_RESOLVER", "DNSID_CONFORMANCE_CA_FILE"} {
		if vars[name] == "" {
			t.Fatalf("env did not export %s:\n%s", name, out)
		}
	}
	zone := vars["DNSID_DEVENV_ZONE"]

	// Register and activate an agent with the SDK's registry client.
	registry, manager := sdk(t, vars, nil)
	keys, err := dnsid.LoadOrCreateLocalKeyProvider(filepath.Join(t.TempDir(), "agent.jwk"), dnsid.JoseAlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	registration, err := registry.RegisterAgent(ctx, &dnsid.AgentRegistrationInput{Name: "sdk", Managed: true, PublicKeyJWK: keys.JWK()}, "")
	if err != nil {
		t.Fatalf("registering through the SDK: %v", err)
	}
	fqdn := registration.Domain
	if fqdn != "sdk."+zone {
		t.Fatalf("registered as %q, want sdk.%s", fqdn, zone)
	}
	detail, err := registry.GetAgentStatus(ctx, fqdn)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Challenge == "" {
		t.Fatalf("no challenge in the status of %s: %+v", fqdn, detail)
	}
	sig, err := keys.Sign([]byte(detail.Challenge))
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.SubmitChallenge(ctx, fqdn, &dnsid.ChallengeRequest{Nonce: detail.Challenge, Signature: base64.RawURLEncoding.EncodeToString(sig.Signature)}); err != nil {
		t.Fatalf("answering the challenge through the SDK: %v", err)
	}

	// Verify it as a relying party does: record through the resolver,
	// documents on the agent's and the entity's names through the front.
	// With no log trust the SDK gets as far as the log and no further,
	// which shows DNS, TLS, the keys and the status all passed; with the
	// stand-in log it verifies.
	_, err = manager.VerifyDomain(ctx, fqdn)
	var verr *dnsid.VerificationError
	if !errors.As(err, &verr) || verr.Code() != dnsid.VerificationCodeLogError {
		t.Fatalf("VerifyDomain(%s) with no log trust = %v, want a %s error after everything before the log passed", fqdn, err, dnsid.VerificationCodeLogError)
	}
	_, manager = sdk(t, vars, issuedLog(t))
	verified, err := manager.VerifyDomain(ctx, fqdn)
	if err != nil {
		t.Fatalf("VerifyDomain(%s) through the devenv: %v", fqdn, err)
	}
	if verified.Domain() != fqdn {
		t.Fatalf("verified %q, want %q", verified.Domain(), fqdn)
	}
	recordBefore := lookupTXT(t, vars["DNSID_DNS_SERVER"], "_dnsid."+fqdn)
	events, err := registry.GetAgentEvents(ctx, fqdn, nil)
	if err != nil {
		t.Fatal(err)
	}
	eventsBefore := len(events.Events)
	if eventsBefore == 0 {
		t.Fatal("no events after registration and activation")
	}

	// The runner, on the exports alone.
	runner := exec.Command(filepath.Join(bin, "dnsid-conformance"), "--suite", "spec", "--suite", "core", "--release")
	runner.Env = append(childEnv(), envList(vars)...)
	if report, err := runner.CombinedOutput(); err != nil {
		t.Fatalf("dnsid-conformance on the exports: %v\n%s", err, report)
	} else {
		t.Logf("dnsid-conformance:\n%s", report)
	}

	// Down and up: the same agent verifies again, with no new record or
	// event written, through the same exports.
	if out, code := devenv(t, state, "down"); code != 0 {
		t.Fatalf("down exited %d:\n%s", code, out)
	}
	if _, err := manager.VerifyDomain(ctx, "nobody."+zone); err == nil {
		t.Fatal("a verification succeeded while the environment was down")
	}
	if out, code := devenv(t, state, "up"); code != 0 {
		t.Fatalf("second up exited %d:\n%s", code, out)
	}
	again, code := devenv(t, state, "env")
	if code != 0 || again != out {
		t.Fatalf("env after down and up differs:\n%s\nwas:\n%s", again, out)
	}
	registry, manager = sdk(t, vars, issuedLog(t)) // a fresh manager: nothing cached
	if _, err := manager.VerifyDomain(ctx, fqdn); err != nil {
		t.Fatalf("VerifyDomain(%s) after down and up: %v", fqdn, err)
	}
	if recordAfter := lookupTXT(t, vars["DNSID_DNS_SERVER"], "_dnsid."+fqdn); strings.Join(recordAfter, "") != strings.Join(recordBefore, "") {
		t.Fatalf("the record changed across down and up:\n%s\nwas:\n%s", recordAfter, recordBefore)
	}
	events, err = registry.GetAgentEvents(ctx, fqdn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(events.Events) != eventsBefore {
		t.Fatalf("%d events after down and up, want the %d from before: the restart must write none", len(events.Events), eventsBefore)
	}

	// up while up is refused; reset takes it all down.
	if _, code := devenv(t, state, "up"); code == 0 {
		t.Fatal("a second up while up exited 0")
	}
	if out, code := devenv(t, state, "reset"); code != 0 {
		t.Fatalf("reset exited %d:\n%s", code, out)
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the state directory is still there after reset: %v", err)
	}
	if _, code := devenv(t, state, "env"); code == 0 {
		t.Fatal("env after reset exited 0")
	}
}

// envList turns the exports into KEY=value entries for a child.
func envList(vars map[string]string) []string {
	var list []string
	for k, v := range vars {
		list = append(list, k+"="+v)
	}
	return list
}

// TestUsage pins the exit codes a script relies on.
func TestUsage(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	tests := []struct {
		name string
		args []string
		code int
	}{
		{"no command", nil, exitUsage},
		{"unknown command", []string{"bogus"}, exitUsage},
		{"unknown flag after the command", []string{"up", "--bogus"}, exitUsage},
		{"stray argument", []string{"down", "extra"}, exitUsage},
		{"env before up", []string{"env"}, exitFail},
		{"down before up is fine", []string{"down"}, exitOK},
		{"reset before up is fine", []string{"reset"}, exitOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			code := run(t.Context(), append([]string{"dnsid-devenv", "--state", state}, tt.args...), &out, &errb)
			if code != tt.code {
				t.Fatalf("exit %d, want %d; stderr %s", code, tt.code, errb.String())
			}
		})
	}
}
