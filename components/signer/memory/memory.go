// Package memory is the local profile's signer: an entity key generated
// at start and kept only in the process. No configuration file can
// select it, since every restart changes the key and the records it
// signed stop verifying.
package memory

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log/slog"

	"github.com/dnsid-ai/server/components/signer"
)

// Signer is an entity key kept only in the process. Every start has a
// different key.
type Signer struct{ *signer.Ed25519 }

// New generates a fresh Ed25519 entity key.
func New() (*Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("signer: generating the entity key: %w", err)
	}
	s, err := signer.NewEd25519(priv)
	if err != nil {
		return nil, err
	}
	return &Signer{s}, nil
}

// ApplyLogger warns on logger that the key is lost at exit.
func (*Signer) ApplyLogger(logger *slog.Logger) {
	logger.Warn("signer is memory: the entity key is lost at exit, and no record it signed verifies after a restart")
}
