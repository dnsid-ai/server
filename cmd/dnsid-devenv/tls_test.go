package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// TestCA checks the CA persists across calls, that the leaf it issues
// covers the base host, the zone, the names one label below it and the
// entity, and that a client trusting the CA alone accepts a server
// presenting the leaf under each of those names.
func TestCA(t *testing.T) {
	dir := t.TempDir()
	ca1, err := loadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := loadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ca1.cert.Equal(ca2.cert) {
		t.Fatal("a second load generated a new CA")
	}
	info, err := os.Stat(filepath.Join(dir, caKeyFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("CA key mode = %v, %v; want 0600", info, err)
	}
	c := config{Zone: "agents.example.test", Entity: "example.test", BaseHost: "localhost"}
	if err := ca1.issueLeaf(dir, c.tlsNames(), []net.IP{net.IPv4(127, 0, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	leaf, err := loadLeaf(dir)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := caPool(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(r.Host)) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	for _, name := range []string{"localhost", "agents.example.test", "alice.agents.example.test", "example.test", "127.0.0.1"} {
		t.Run(name, func(t *testing.T) {
			conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12})
			if err != nil {
				t.Fatalf("a client trusting the CA refused the leaf for %s: %v", name, err)
			}
			conn.Close()
		})
	}
	for _, name := range []string{"deep.alice.agents.example.test", "other.test"} {
		t.Run(name+" is not covered", func(t *testing.T) {
			conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12})
			if err == nil {
				conn.Close()
				t.Fatalf("the leaf was accepted for %s", name)
			}
		})
	}
	t.Run("system roots do not trust it", func(t *testing.T) {
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12})
		if err == nil {
			conn.Close()
			t.Fatal("the system roots accepted the private CA's leaf")
		}
	})
}
