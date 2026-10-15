package main

import (
	"path/filepath"
	"testing"
)

func TestDefaultStateDir(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/tmp/xdg-state")
	if dir, err := defaultStateDir(); err != nil || dir != "/tmp/xdg-state/dnsid-devenv" {
		t.Fatalf("with XDG_STATE_HOME: %q, %v", dir, err)
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", "/tmp/home")
	if dir, err := defaultStateDir(); err != nil || dir != "/tmp/home/.dnsid-devenv" {
		t.Fatalf("without XDG_STATE_HOME: %q, %v", dir, err)
	}
	if dir, err := stateDir("rel"); err != nil || !filepath.IsAbs(dir) {
		t.Fatalf("stateDir(rel) = %q, %v; want absolute", dir, err)
	}
}

// TestDecide pins the precedence of up's values: a flag, then what the
// last up saved, then the default; a port of 0 becomes a real port; the
// server's own listeners are always fresh.
func TestDecide(t *testing.T) {
	server := filepath.Join(t.TempDir(), "dnsid-server")
	writeExecutable(t, server)
	t.Run("defaults", func(t *testing.T) {
		c, err := decide(t.Context(), upConfig{server: server}, config{})
		if err != nil {
			t.Fatal(err)
		}
		if c.Zone != defaultZone || c.Entity != defaultZone || c.BaseHost != defaultBaseHost || c.HTTPSListen != defaultHTTPSListen || c.ResolverListen != defaultResolverListen {
			t.Fatalf("defaults: %+v", c)
		}
		if c.ServerListen == "" || c.ServerDNSListen == "" || c.ServerListen == c.ServerDNSListen {
			t.Fatalf("server listeners: %+v", c)
		}
	})
	t.Run("saved beats default, flag beats saved", func(t *testing.T) {
		saved := config{Zone: "saved.test", Entity: "saved.test", HTTPSListen: "127.0.0.1:9443", ResolverListen: "127.0.0.1:9453", Server: server}
		c, err := decide(t.Context(), upConfig{zone: "Flag.Test."}, saved)
		if err != nil {
			t.Fatal(err)
		}
		if c.Zone != "flag.test" || c.Entity != "saved.test" || c.HTTPSListen != "127.0.0.1:9443" || c.ResolverListen != "127.0.0.1:9453" || c.Server != server {
			t.Fatalf("got %+v", c)
		}
	})
	t.Run("port 0 becomes a port", func(t *testing.T) {
		c, err := decide(t.Context(), upConfig{server: server, httpsListen: "127.0.0.1:0"}, config{})
		if err != nil {
			t.Fatal(err)
		}
		if c.HTTPSListen == "127.0.0.1:0" || c.hostedPort() == "0" || c.hostedPort() == "" {
			t.Fatalf("https listen %q, hosted port %q", c.HTTPSListen, c.hostedPort())
		}
		if c.baseURL() != "https://localhost:"+c.hostedPort() {
			t.Fatalf("base URL %q", c.baseURL())
		}
	})
	t.Run("missing server", func(t *testing.T) {
		if _, err := decide(t.Context(), upConfig{server: filepath.Join(t.TempDir(), "none")}, config{}); err == nil {
			t.Fatal("decide with a missing --server returned nil")
		}
	})
	t.Run("bad address", func(t *testing.T) {
		if _, err := decide(t.Context(), upConfig{server: server, httpsListen: "nonsense"}, config{}); err == nil {
			t.Fatal("decide with an unparsable --https-listen returned nil")
		}
	})
}

func writeExecutable(t *testing.T, path string) {
	t.Helper()
	if err := writeFileAtomic(path, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}
