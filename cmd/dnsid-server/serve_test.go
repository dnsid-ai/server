package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dnsid-ai/server/server"
)

// TestDeps checks the wiring the flags select: the zone is required and
// normalised, the entity defaults to it, and the anonymous flag decides
// who may call the API.
func TestDeps(t *testing.T) {
	tests := []struct {
		name       string
		cfg        serveConfig
		wantErr    bool
		wantZone   string
		wantEntity string
		wantAPI    int
	}{
		{"zone required", serveConfig{store: storeMemory}, true, "", "", 0},
		{"zone invalid", serveConfig{store: storeMemory, zone: "not a zone"}, true, "", "", 0},
		{"entity invalid", serveConfig{store: storeMemory, zone: "agents.example.test", entity: "-x"}, true, "", "", 0},
		{"default refuses the API", serveConfig{store: storeMemory, zone: "Agents.Example.Test."}, false, "agents.example.test", "agents.example.test", http.StatusUnauthorized},
		{"entity set", serveConfig{store: storeMemory, zone: "agents.example.test", entity: "example.test"}, false, "agents.example.test", "example.test", http.StatusUnauthorized},
		{"anonymous lets the request through", serveConfig{store: storeMemory, zone: "agents.example.test", allowInsecureAnonymous: true}, false, "agents.example.test", "agents.example.test", http.StatusNotFound},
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
			if d.Zone != tt.wantZone || d.Entity != tt.wantEntity || d.Store == nil {
				t.Fatalf("deps = zone %q entity %q store %v", d.Zone, d.Entity, d.Store)
			}
			h := server.New(d)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/nothing-here", nil))
			if rec.Code != tt.wantAPI {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantAPI)
			}
		})
	}
}

func TestServeRejectsUnknownStore(t *testing.T) {
	for _, store := range []string{"postgres", "sqlite"} {
		err := serve(context.Background(), serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: store})
		if err == nil {
			t.Fatalf("store=%s: serve returned nil, want an error", store)
		}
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

// TestServeCreatesIssuerKey checks that a first start writes the issuer key
// under the data directory where the next start will find it.
func TestServeCreatesIssuerKey(t *testing.T) {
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
	t.Run("needs the memory store", func(t *testing.T) {
		cfg := serveConfig{zone: "agents.example.test", listen: "127.0.0.1:0", store: storeSQLite, dnsListen: "127.0.0.1:0", dataDir: t.TempDir()}
		err := serve(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "--dns-listen") {
			t.Fatalf("serve returned %v, want an error naming --dns-listen", err)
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
