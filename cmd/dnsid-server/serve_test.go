package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server"
	"github.com/dnsid-ai/server/sqlite"
)

// TestDeps checks the wiring the flags select: the zone is required and
// normalised, the entity defaults to it, the anonymous flag decides
// whether a request with no key may call the API, and the self-managed
// flag is carried through.
func TestDeps(t *testing.T) {
	tests := []struct {
		name            string
		cfg             serveConfig
		wantErr         bool
		wantZone        string
		wantEntity      string
		wantAPI         int
		wantSelfManaged bool
	}{
		{"zone required", serveConfig{store: storeMemory}, true, "", "", 0, false},
		{"zone invalid", serveConfig{store: storeMemory, zone: "not a zone"}, true, "", "", 0, false},
		{"entity invalid", serveConfig{store: storeMemory, zone: "agents.example.test", entity: "-x"}, true, "", "", 0, false},
		{"token lifetime negative", serveConfig{store: storeMemory, zone: "agents.example.test", tokenLifetime: -1}, true, "", "", 0, false},
		{"default refuses the API", serveConfig{store: storeMemory, zone: "Agents.Example.Test."}, false, "agents.example.test", "agents.example.test", http.StatusUnauthorized, false},
		{"entity set", serveConfig{store: storeMemory, zone: "agents.example.test", entity: "example.test"}, false, "agents.example.test", "example.test", http.StatusUnauthorized, false},
		{"anonymous lets the request through", serveConfig{store: storeMemory, zone: "agents.example.test", allowInsecureAnonymous: true}, false, "agents.example.test", "agents.example.test", http.StatusNotFound, false},
		{"self-managed allowed", serveConfig{store: storeMemory, zone: "agents.example.test", allowSelfManaged: true}, false, "agents.example.test", "agents.example.test", http.StatusUnauthorized, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := deps(tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Fatalf("deps error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if d.Zone != tt.wantZone || d.Entity != tt.wantEntity || d.AllowSelfManaged != tt.wantSelfManaged {
				t.Fatalf("deps = zone %q entity %q self-managed %v", d.Zone, d.Entity, d.AllowSelfManaged)
			}
			d.Authenticator = authenticator(tt.cfg, &registry.MemoryStore{})
			h := server.New(d)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/nothing-here", nil))
			if rec.Code != tt.wantAPI {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantAPI)
			}
		})
	}
}

// TestAuthenticator checks that a key the bootstrap installed
// authenticates as an admin through the authenticator the flags select,
// with and without the anonymous fallback, and that a wrong key is
// refused unless the fallback admits it.
func TestAuthenticator(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		t.Run(map[bool]string{false: "api keys only", true: "api keys then anonymous"}[anonymous], func(t *testing.T) {
			cfg := serveConfig{store: storeMemory, zone: "agents.example.test", allowInsecureAnonymous: anonymous}
			d, err := deps(cfg)
			if err != nil {
				t.Fatal(err)
			}
			store := &registry.MemoryStore{}
			d.Store, d.Authenticator = store, authenticator(cfg, store)
			const key = "an-operator-key-of-decent-length"
			if _, err := server.EnsureBootstrapKey(t.Context(), store, key); err != nil {
				t.Fatal(err)
			}
			var got server.Principal
			h := server.New(d, server.WithHandler("GET /api/v1/whoami", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got, _ = server.PrincipalFrom(r.Context())
			})))
			req := httptest.NewRequest(http.MethodGet, "/api/v1/whoami", nil)
			req.Header.Set("Authorization", "Bearer "+key)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || got.Role != server.RoleAdmin || got.Name == "anonymous" {
				t.Fatalf("with the key: %d as %+v, want 200 as the key's admin principal", rec.Code, got)
			}

			req.Header.Set("Authorization", "Bearer wrong-key")
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			want := http.StatusUnauthorized
			if anonymous {
				want = http.StatusOK // the fallback admits it as anonymous
			}
			if rec.Code != want {
				t.Fatalf("with a wrong key: %d, want %d", rec.Code, want)
			}
		})
	}
}

func TestServeRefusesShortBootstrapKey(t *testing.T) {
	err := serve(context.Background(), serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dataDir: t.TempDir(), bootstrapAdminKey: "short"})
	if err == nil || !strings.Contains(err.Error(), "bootstrap admin key") {
		t.Fatalf("serve returned %v, want an error naming the bootstrap admin key", err)
	}
}

func TestServeRejectsUnknownStore(t *testing.T) {
	err := serve(context.Background(), serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: "postgres", dataDir: t.TempDir()})
	if err == nil {
		t.Fatal("serve returned nil, want an error")
	}
}

// TestOpenStore checks that the flag picks the store: memory needs no
// file, sqlite is registry.db under the data directory, anything else is
// refused before anything is written.
func TestOpenStore(t *testing.T) {
	tests := []struct {
		name     string
		store    string
		wantType registry.Store
		wantFile bool
		wantErr  bool
	}{
		{"memory", storeMemory, &registry.MemoryStore{}, false, false},
		{"sqlite", storeSQLite, &sqlite.Store{}, true, false},
		{"unknown", "postgres", nil, false, true},
		{"empty", "", nil, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			st, closeStore, err := openStore(serveConfig{store: tt.store, dataDir: dir})
			if (err != nil) != tt.wantErr {
				t.Fatalf("openStore error = %v, wantErr %v", err, tt.wantErr)
			}
			if _, statErr := os.Stat(filepath.Join(dir, registryDBFile)); (statErr == nil) != tt.wantFile {
				t.Fatalf("stat %s = %v, want file %v", registryDBFile, statErr, tt.wantFile)
			}
			if err != nil {
				return
			}
			if reflect.TypeOf(st) != reflect.TypeOf(tt.wantType) {
				t.Fatalf("store is %T, want %T", st, tt.wantType)
			}
			if err := closeStore(); err != nil {
				t.Fatalf("close: %v", err)
			}
		})
	}
}

// TestServeSQLiteStore checks that serve on the sqlite profile creates the
// database under the data directory with the schema applied, closes it
// cleanly on shutdown, and that the next start finds the data it wrote.
func TestServeSQLiteStore(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeSQLite, dataDir: dir}
	runOnce := func() {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- serve(ctx, cfg) }()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serve returned %v after cancel, want nil", err)
		}
	}
	runOnce()
	path := filepath.Join(dir, registryDBFile)
	for _, name := range []string{registryDBFile + "-wal", registryDBFile + "-shm"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s is still there after shutdown; the store was not closed", name)
		}
	}
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("the database was not created on first start: %v", err)
	}
	if st.SchemaVersion() < 2 {
		t.Fatalf("schema version = %d, want the migrations applied", st.SchemaVersion())
	}
	agent := registry.Agent{FQDN: "survivor.agents.example.test", State: registry.StateActive}
	if err := st.CreateAgent(context.Background(), &agent); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	runOnce()
	st, err = sqlite.Open(path)
	if err != nil {
		t.Fatalf("reopen after second start: %v", err)
	}
	defer st.Close()
	got, err := st.Agent(context.Background(), agent.FQDN)
	if err != nil {
		t.Fatalf("the agent written before the second start is gone: %v", err)
	}
	if got.State != registry.StateActive {
		t.Fatalf("state = %s, want %s", got.State, registry.StateActive)
	}
}

func TestServeStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dataDir: t.TempDir()})
	}()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve returned %v after cancel, want nil", err)
	}
}

// TestServeCreatesKeys checks that a first start writes the issuer key and
// the entity key under the data directory, and that a second start on the
// same directory finds the same entity key, so records keep verifying
// across a restart.
func TestServeCreatesKeys(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dataDir: dir})
	}()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve returned %v after cancel, want nil", err)
	}
	if _, err := loadOrCreateRSAKey(filepath.Join(dir, issuerKeyFile)); err != nil {
		t.Fatalf("issuer key was not written on first start: %v", err)
	}
	entity, err := loadOrCreateEd25519Key(filepath.Join(dir, entityKeyFile))
	if err != nil {
		t.Fatalf("entity key was not written on first start: %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	go func() {
		done <- serve(ctx, serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dataDir: dir})
	}()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("second serve returned %v after cancel, want nil", err)
	}
	again, err := loadOrCreateEd25519Key(filepath.Join(dir, entityKeyFile))
	if err != nil || !again.Equal(entity) {
		t.Fatalf("entity key changed across a restart: %v", err)
	}
}

// TestServeOpensLog checks that a first start creates the transparency log
// under the data directory, key and storage, where the next start reopens it.
func TestServeOpensLog(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dataDir: dir})
	}()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve returned %v after cancel, want nil", err)
	}
	for _, name := range []string{"tlog/log.key", "tlog/log/checkpoint"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s was not written on first start: %v", name, err)
		}
	}
}

func TestServeRejectsBadLogConfig(t *testing.T) {
	cases := map[string]serveConfig{
		"prefix with a trailing slash": {listen: "127.0.0.1:0", store: storeMemory, logPrefix: "http://localhost:8080/log/"},
		"prefix without a scheme":      {listen: "127.0.0.1:0", store: storeMemory, logPrefix: "localhost:8080/log"},
		"unknown scope":                {listen: "127.0.0.1:0", store: storeMemory, logScope: "mainnet"},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			cfg.dataDir = t.TempDir()
			if err := serve(context.Background(), cfg); err == nil {
				t.Fatal("serve returned nil, want an error")
			}
		})
	}
}

func TestResolveLogPrefix(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		baseURL    string
		wantPrefix string
		wantOrigin string
		wantErr    bool
	}{
		{"derived from base url", "", "http://localhost:8080", "http://localhost:8080/log", "localhost:8080/log", false},
		{"explicit prefix", "https://log.example/dnsid", "http://localhost:8080", "https://log.example/dnsid", "log.example/dnsid", false},
		{"prefix at the root", "https://registry.example", "http://localhost:8080", "https://registry.example", "registry.example", false},
		{"trailing slash refused", "https://registry.example/log/", "http://localhost:8080", "", "", true},
		{"query refused", "https://registry.example/log?x", "http://localhost:8080", "", "", true},
		{"no scheme refused", "registry.example/log", "http://localhost:8080", "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prefix, origin, err := resolveLogPrefix(tt.raw, tt.baseURL)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if prefix != tt.wantPrefix || origin != tt.wantOrigin {
				t.Fatalf("got %q, %q; want %q, %q", prefix, origin, tt.wantPrefix, tt.wantOrigin)
			}
		})
	}
}

func TestResolveBaseURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		listen  string
		want    string
		wantErr bool
	}{
		{"derived from port only", "", ":8080", "http://localhost:8080", false},
		{"derived from host and port", "", "127.0.0.1:9000", "http://127.0.0.1:9000", false},
		{"derived from unspecified v4", "", "0.0.0.0:8080", "http://localhost:8080", false},
		{"derived from v6", "", "[::1]:8080", "http://[::1]:8080", false},
		{"derived from bad listen", "", "8080", "", true},
		{"https origin", "https://registry.example", ":8080", "https://registry.example", false},
		{"trailing slash trimmed", "https://registry.example/", ":8080", "https://registry.example", false},
		{"with port", "http://localhost:8080", ":8080", "http://localhost:8080", false},
		{"path prefix refused", "https://registry.example/dnsid", ":8080", "", true},
		{"query refused", "https://registry.example?x=1", ":8080", "", true},
		{"credentials refused", "https://user@registry.example", ":8080", "", true},
		{"other scheme refused", "ftp://registry.example", ":8080", "", true},
		{"no host refused", "https://", ":8080", "", true},
		{"not a url", "registry.example", ":8080", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveBaseURL(tt.raw, tt.listen)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestServeDNSListen(t *testing.T) {
	t.Run("runs with the sqlite store", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- serve(ctx, serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeSQLite, dnsListen: "127.0.0.1:0", dataDir: t.TempDir()})
		}()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serve returned %v after cancel, want nil: the nameserver reads the provider, whatever the store", err)
		}
	})

	t.Run("needs the memory provider", func(t *testing.T) {
		cfg := serveConfig{listen: "127.0.0.1:0", store: storeMemory, dnsListen: "127.0.0.1:0", dnsProvider: dnsProviderCoreDNS, zone: "example.test", dataDir: t.TempDir()}
		err := serve(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "--dns-provider") {
			t.Fatalf("serve returned %v, want an error naming --dns-provider", err)
		}
	})

	t.Run("bad address fails at start", func(t *testing.T) {
		cfg := serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dnsListen: "127.0.0.1:notaport", dataDir: t.TempDir()}
		if err := serve(context.Background(), cfg); err == nil {
			t.Fatal("serve returned nil for an unusable --dns-listen")
		}
	})

	t.Run("stops with the server", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- serve(ctx, serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dnsListen: "127.0.0.1:0", dataDir: t.TempDir()})
		}()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serve returned %v after cancel, want nil", err)
		}
	})
}

func TestServeDNSProvider(t *testing.T) {
	t.Run("unknown provider is refused", func(t *testing.T) {
		cfg := serveConfig{listen: "127.0.0.1:0", store: storeMemory, dnsProvider: "route53", dataDir: t.TempDir()}
		if err := serve(context.Background(), cfg); err == nil {
			t.Fatal("serve returned nil for an unknown --dns-provider")
		}
	})

	t.Run("coredns needs a zone", func(t *testing.T) {
		cfg := serveConfig{listen: "127.0.0.1:0", store: storeMemory, dnsProvider: dnsProviderCoreDNS, dataDir: t.TempDir()}
		err := serve(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "--zone") {
			t.Fatalf("serve returned %v, want an error naming --zone", err)
		}
	})

	t.Run("route53 needs a hosted zone id", func(t *testing.T) {
		cfg := serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dnsProvider: dnsProviderRoute53, dataDir: t.TempDir()}
		err := serve(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "--route53-hosted-zone-id") {
			t.Fatalf("serve returned %v, want an error naming --route53-hosted-zone-id", err)
		}
	})

	t.Run("route53 starts from the AWS environment", func(t *testing.T) {
		// The client is built from the default AWS configuration, with
		// credentials resolved on the first request; point the SDK at an
		// empty environment so the developer's own profile is not read.
		t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "config"))
		t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "credentials"))
		t.Setenv("AWS_PROFILE", "")
		t.Setenv("AWS_REGION", "us-east-1")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- serve(ctx, serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dnsProvider: dnsProviderRoute53, route53HostedZoneID: "Z123", dataDir: t.TempDir()})
		}()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serve returned %v after cancel, want nil", err)
		}
	})

	for _, tt := range []struct {
		name     string
		username string
		token    string
	}{
		{"namecom needs a username", "", "t0k3n"},
		{"namecom needs a token", "alice", ""},
		{"namecom needs both", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dnsProvider: dnsProviderNamecom, namecomUsername: tt.username, namecomToken: tt.token, dataDir: t.TempDir()}
			err := serve(context.Background(), cfg)
			if err == nil || !strings.Contains(err.Error(), "--namecom-username") || !strings.Contains(err.Error(), "--namecom-token") {
				t.Fatalf("serve returned %v, want an error naming --namecom-username and --namecom-token", err)
			}
		})
	}

	t.Run("namecom starts with credentials", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- serve(ctx, serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeMemory, dnsProvider: dnsProviderNamecom, namecomUsername: "alice", namecomToken: "t0k3n", dataDir: t.TempDir()})
		}()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serve returned %v after cancel, want nil", err)
		}
	})

	t.Run("coredns writes the zone file under the data directory", func(t *testing.T) {
		dir := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- serve(ctx, serveConfig{listen: "127.0.0.1:0", store: storeMemory, dnsProvider: dnsProviderCoreDNS, zone: "agents.example", dataDir: dir})
		}()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serve returned %v after cancel, want nil", err)
		}
		data, err := os.ReadFile(filepath.Join(dir, corednsDir, "agents.example.zone"))
		if err != nil {
			t.Fatalf("zone file was not written on first start: %v", err)
		}
		if !strings.Contains(string(data), "agents.example. 3600 IN SOA ns1.agents.example.") {
			t.Fatalf("zone file does not carry the SOA for the zone:\n%s", data)
		}
	})

	t.Run("coredns honours the zone file and nameserver flags", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "zones", "z.zone")
		cfg := serveConfig{listen: "127.0.0.1:0", store: storeMemory, dnsProvider: dnsProviderCoreDNS, zone: "agents.example", corednsZoneFile: path, corednsNameservers: []string{"a.ns.example", "b.ns.example"}, dataDir: t.TempDir()}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- serve(ctx, cfg) }()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serve returned %v after cancel, want nil", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("zone file was not written at --coredns-zone-file: %v", err)
		}
		for _, want := range []string{"IN SOA a.ns.example.", "IN NS a.ns.example.", "IN NS b.ns.example."} {
			if !strings.Contains(string(data), want) {
				t.Errorf("zone file lacks %q:\n%s", want, data)
			}
		}
	})
}

// TestKeyFetcher checks the fetcher the self-managed flags build: none
// without them, the CA file read into the roots, resolve entries parsed
// and normalised, and a bad file or entry refused at start.
func TestKeyFetcher(t *testing.T) {
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, testCAPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	notCA := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(notCA, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name        string
		cfg         serveConfig
		wantNil     bool
		wantErr     bool
		wantRoots   bool
		wantResolve map[string]string
	}{
		{"neither flag", serveConfig{}, true, false, false, nil},
		{"ca file", serveConfig{agentCAFile: caFile}, false, false, true, nil},
		{"resolve", serveConfig{selfManagedResolve: []string{"Self-Managed.Example.Test.=127.0.0.1:20443"}}, false, false, false, map[string]string{"self-managed.example.test": "127.0.0.1:20443"}},
		{"both", serveConfig{agentCAFile: caFile, selfManagedResolve: []string{"a.test=127.0.0.1:1", "b.test=[::1]:2"}}, false, false, true, map[string]string{"a.test": "127.0.0.1:1", "b.test": "[::1]:2"}},
		{"missing ca file", serveConfig{agentCAFile: filepath.Join(t.TempDir(), "nope.pem")}, false, true, false, nil},
		{"ca file without a certificate", serveConfig{agentCAFile: notCA}, false, true, false, nil},
		{"resolve without =", serveConfig{selfManagedResolve: []string{"a.test:127.0.0.1:1"}}, false, true, false, nil},
		{"resolve without a port", serveConfig{selfManagedResolve: []string{"a.test=127.0.0.1"}}, false, true, false, nil},
		{"resolve with a bad name", serveConfig{selfManagedResolve: []string{"not a name=127.0.0.1:1"}}, false, true, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := keyFetcher(tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Fatalf("keyFetcher error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if (f == nil) != tt.wantNil {
				t.Fatalf("fetcher = %v, want nil %v", f, tt.wantNil)
			}
			if f == nil {
				return
			}
			https, ok := f.(*registry.HTTPSKeyFetcher)
			if !ok {
				t.Fatalf("fetcher is %T", f)
			}
			if (https.RootCAs != nil) != tt.wantRoots {
				t.Fatalf("RootCAs set = %v, want %v", https.RootCAs != nil, tt.wantRoots)
			}
			if !reflect.DeepEqual(https.Resolve, tt.wantResolve) {
				t.Fatalf("Resolve = %v, want %v", https.Resolve, tt.wantResolve)
			}
		})
	}

	t.Run("through deps", func(t *testing.T) {
		d, err := deps(serveConfig{zone: "agents.example.test", agentCAFile: caFile})
		if err != nil || d.KeyFetcher == nil {
			t.Fatalf("deps = %+v, %v; want a key fetcher", d, err)
		}
		if _, err := deps(serveConfig{zone: "agents.example.test", agentCAFile: notCA}); err == nil {
			t.Fatal("deps accepted a CA file without a certificate")
		}
	})
}

// testCAPEM is a self-signed CA certificate as PEM.
func testCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestServeRepublishesAtStart is the memory provider's resync: an agent
// the sqlite store remembers from before a restart is answered for by
// the nameserver again after the server is back, with no new transition.
func TestServeRepublishesAtStart(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlite.Open(filepath.Join(dir, registryDBFile))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := json.Marshal(map[string]string{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	r := &registry.Registry{Store: st, Zone: "agents.example.test"}
	agent, _, err := r.Register(context.Background(), registry.Registration{Name: "alice", OperationalKey: jwk})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeSQLite, dataDir: dir, dnsListen: dnsAddr})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve returned %v after cancel, want nil", err)
		}
	})

	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, dnsAddr)
	}}
	name := "_dnsid." + agent.FQDN + "."
	deadline := time.Now().Add(10 * time.Second)
	for {
		values, err := resolver.LookupTXT(ctx, name)
		if err == nil && len(values) == 1 && strings.HasPrefix(values[0], "v=") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TXT %s = %v, %v after the restart; want the republished record", name, values, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, err = sqlite.Open(filepath.Join(dir, registryDBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	events, err := st.Events(context.Background(), agent.FQDN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("%d events after the restart, want the one registration: the resync must not transition", len(events))
	}
}
