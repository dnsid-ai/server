package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestShellQuote(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", "''"},
		{"plain", "'plain'"},
		{"with space", "'with space'"},
		{"it's", `'it'\''s'`},
		{"$HOME `x` \"q\"", "'$HOME `x` \"q\"'"},
	}
	for _, tt := range tests {
		if got := shellQuote(tt.in); got != tt.want {
			t.Errorf("shellQuote(%q) = %s, want %s", tt.in, got, tt.want)
		}
	}
}

// TestEnv checks the exports against the configuration: every name the
// SDKs and the runner read, with the base URL on the front's port, the
// CA file under the state directory and the loopback names allowed.
func TestEnv(t *testing.T) {
	dir := t.TempDir()
	c := config{Zone: "agents.example.test", Entity: "example.test", BaseHost: "localhost", HTTPSListen: "127.0.0.1:8443", ResolverListen: "127.0.0.1:8453", ServerListen: "127.0.0.1:1", ServerDNSListen: "127.0.0.1:2", Server: "/bin/true"}
	if err := saveConfig(dir, c); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := env(dir, &out); err != nil {
		t.Fatal(err)
	}
	key, err := loadOrCreateAdminKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"DNSID_REGISTRY_URL":         "https://localhost:8443",
		"DNSID_REGISTRY":             "https://localhost:8443",
		"DNSID_API_KEY":              key,
		"DNSID_DNS_SERVER":           "127.0.0.1:8453",
		"DNSID_CA_BUNDLE":            filepath.Join(dir, caCertFile),
		"DNSID_PRIVATE_HOSTS":        "localhost,.agents.example.test,example.test",
		"DNSID_CONFORMANCE_BASE_URL": "https://localhost:8443",
		"DNSID_CONFORMANCE_API_KEY":  key,
		"DNSID_CONFORMANCE_RESOLVER": "127.0.0.1:8453",
		"DNSID_CONFORMANCE_CA_FILE":  filepath.Join(dir, caCertFile),
		"DNSID_DEVENV_STATE":         dir,
		"DNSID_DEVENV_ZONE":          "agents.example.test",
	}
	got := parseEnv(t, out.String())
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %q, want %q", name, got[name], value)
		}
	}
	if len(got) != len(want) {
		t.Errorf("env printed %d variables, want %d:\n%s", len(got), len(want), out.String())
	}
	if strings.Contains(out.String(), "DNSID_LOG_POLICY_URL") {
		t.Error("DNSID_LOG_POLICY_URL is exported; the SDK cannot verify this server's log yet")
	}
	if c.logPolicyURL() != "https://localhost:8443/log/dnsid-policy" {
		t.Errorf("logPolicyURL = %q", c.logPolicyURL())
	}
}

func TestEnvBeforeUp(t *testing.T) {
	var out bytes.Buffer
	if err := env(t.TempDir(), &out); err == nil {
		t.Fatal("env with no configuration returned nil")
	}
}
