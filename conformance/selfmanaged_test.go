package conformance_test

import (
	"crypto/x509"
	"net"
	"path/filepath"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

// TestSelfManagedCARoundTrip checks a generated CA is a CA, survives being
// written and loaded, and that a host without one is not ready.
func TestSelfManagedCARoundTrip(t *testing.T) {
	ca, err := conformance.NewSelfManagedCA()
	if err != nil {
		t.Fatal(err)
	}
	if ca.Leaf == nil || !ca.Leaf.IsCA || ca.PrivateKey == nil {
		t.Fatalf("NewSelfManagedCA gave %+v, want a CA with a key", ca)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	if err := conformance.WriteSelfManagedCA(ca, certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := conformance.LoadSelfManagedCA(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Leaf.Equal(ca.Leaf) {
		t.Fatal("the loaded certificate is not the one written")
	}
	pool := x509.NewCertPool()
	pool.AddCert(loaded.Leaf)
	if _, err := ca.Leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("the CA does not verify against itself: %v", err)
	}
	if _, err := conformance.LoadSelfManagedCA(keyPath, certPath); err == nil {
		t.Fatal("loading the files the wrong way round succeeded")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cases := []struct {
		name string
		host conformance.SelfManagedHost
		want bool
	}{
		{"complete", conformance.SelfManagedHost{Domain: "self-managed.example.test", Listener: ln, CA: ca}, true},
		{"no domain", conformance.SelfManagedHost{Listener: ln, CA: ca}, false},
		{"no listener", conformance.SelfManagedHost{Domain: "self-managed.example.test", CA: ca}, false},
		{"no ca", conformance.SelfManagedHost{Domain: "self-managed.example.test", Listener: ln}, false},
		{"zero", conformance.SelfManagedHost{}, false},
	}
	for _, tc := range cases {
		if got := tc.host.Ready(); got != tc.want {
			t.Errorf("%s: Ready = %v, want %v", tc.name, got, tc.want)
		}
	}
}
