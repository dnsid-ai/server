package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreateRSAKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "oidc-issuer.pem")

	first, err := loadOrCreateRSAKey(path)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("key file was not created: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("key file mode = %o, want 600", mode)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("key directory holds %d entries, want only the key", len(entries))
	}

	second, err := loadOrCreateRSAKey(path)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if !first.Equal(second) {
		t.Fatal("second call returned a different key; the file was not reused")
	}
	if first.N.BitLen() != issuerKeyBits {
		t.Fatalf("key is %d bits, want %d", first.N.BitLen(), issuerKeyBits)
	}
}

// ed25519PEM is a valid PKCS #8 key of the wrong kind.
func ed25519PEM(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: keyPEMType, Bytes: der}))
}

func TestLoadOrCreateRSAKeyRefusesBadFile(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"empty", ""},
		{"not pem", "definitely not a key"},
		{"wrong block type", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"},
		{"pem but not pkcs8", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"},
		{"pkcs8 but not rsa", ed25519PEM(t)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key.pem")
			if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadOrCreateRSAKey(path); err == nil {
				t.Fatal("got nil error, want a refusal")
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != tt.content {
				t.Fatal("the bad file was modified; it must be left for the operator")
			}
		})
	}
}

// TestLoadOrCreateEd25519Key checks the entity key file: created on the
// first call, reused on the second, and refused when it holds another
// kind of key, such as the issuer's RSA key.
func TestLoadOrCreateEd25519Key(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "entity.pem")
	first, err := loadOrCreateEd25519Key(path)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("key file was not created: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("key file mode = %o, want 600", mode)
	}
	second, err := loadOrCreateEd25519Key(path)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if !first.Equal(second) {
		t.Fatal("second call returned a different key; the file was not reused")
	}

	rsaPath := filepath.Join(t.TempDir(), "oidc-issuer.pem")
	if _, err := loadOrCreateRSAKey(rsaPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateEd25519Key(rsaPath); err == nil {
		t.Fatal("an RSA key file was accepted as the entity key")
	}
}
