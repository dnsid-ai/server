package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// keyPEMType is the PEM block type of a PKCS #8 private key, which is what
// openssl and every Go program expect.
const keyPEMType = "PRIVATE KEY"

// issuerKeyBits is the size of a generated issuer key: enough for a
// prototype and quick to generate on first start.
const issuerKeyBits = 2048

// loadOrCreateRSAKey returns the RSA private key stored at path as PKCS #8
// PEM, creating it on the first call. The file is written with mode 0600 in
// a directory created with mode 0700, through a temporary file and a
// rename, so a crash mid-write leaves either the old key or none, never a
// truncated one. A file that exists but does not hold an RSA key is an
// error rather than something to overwrite.
func loadOrCreateRSAKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return parseRSAKey(path, data)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reading key file %s: %w", path, err)
	}
	return createRSAKey(path)
}

func parseRSAKey(path string, data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != keyPEMType {
		return nil, fmt.Errorf("key file %s is not a %q PEM block", path, keyPEMType)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing key file %s: %w", path, err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key file %s holds a %T, want an RSA key", path, parsed)
	}
	return key, nil
}

func createRSAKey(path string) (*rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, issuerKeyBits)
	if err != nil {
		return nil, fmt.Errorf("generating key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encoding key: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating key directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return nil, fmt.Errorf("creating key file: %w", err)
	}
	defer os.Remove(tmp.Name()) // a no-op once the rename below has happened
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("setting key file mode: %w", err)
	}
	if err := pem.Encode(tmp, &pem.Block{Type: keyPEMType, Bytes: der}); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("writing key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("writing key file: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return nil, fmt.Errorf("installing key file %s: %w", path, err)
	}
	return key, nil
}
