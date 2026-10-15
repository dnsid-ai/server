package tlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/mod/sumdb/note"
)

const keyPEMType = "PRIVATE KEY"

// signer signs checkpoints with the log key under the configured origin. It
// implements note.Signer so tessera can use it directly. The key file holds
// only the key, not the name, so the operator can change the origin without
// changing the key.
type signer struct {
	name        string
	hash        uint32
	key         ed25519.PrivateKey
	verifierKey string
}

func (s *signer) Name() string                    { return s.name }
func (s *signer) KeyHash() uint32                 { return s.hash }
func (s *signer) Sign(msg []byte) ([]byte, error) { return ed25519.Sign(s.key, msg), nil }

// loadOrCreateSigner reads the Ed25519 key at path, generating and writing
// it when the file does not exist. created reports which happened.
func loadOrCreateSigner(path, name string) (s *signer, created bool, err error) {
	key, err := readKey(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		key, err = createKey(path)
		if err != nil {
			return nil, false, err
		}
		created = true
	case err != nil:
		return nil, false, err
	}
	s, err = newSigner(name, key)
	if err != nil {
		return nil, false, err
	}
	return s, created, nil
}

func newSigner(name string, key ed25519.PrivateKey) (*signer, error) {
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("tlog: log key is not Ed25519")
	}
	vkey, err := note.NewEd25519VerifierKey(name, pub)
	if err != nil {
		return nil, fmt.Errorf("tlog: building verifier key: %w", err)
	}
	// Let the note package compute the key hash and validate the name, so
	// the signer's hash is exactly what a verifier of vkey expects.
	v, err := note.NewVerifier(vkey)
	if err != nil {
		return nil, fmt.Errorf("tlog: origin %q is not a valid log key name: %w", name, err)
	}
	return &signer{name: name, hash: v.KeyHash(), key: key, verifierKey: vkey}, nil
}

func readKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != keyPEMType {
		return nil, fmt.Errorf("tlog: %s is not a PEM %q block", path, keyPEMType)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("tlog: parsing %s: %w", path, err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("tlog: %s holds a %T, want an Ed25519 key", path, parsed)
	}
	return key, nil
}

// createKey generates a key and writes it as PKCS#8 PEM, owner-readable
// only, through a temporary file and rename so a crash never leaves a
// partial key behind.
func createKey(path string) (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tlog: generating log key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("tlog: encoding log key: %w", err)
	}
	raw := pem.EncodeToMemory(&pem.Block{Type: keyPEMType, Bytes: der})

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return nil, fmt.Errorf("tlog: writing log key: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("tlog: writing log key: %w", err)
	}
	return key, nil
}
