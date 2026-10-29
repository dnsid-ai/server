// Package memory is the signer plugin whose entity key is generated at
// start and kept only in the process, for the local profile, which
// writes nothing to disk.
package memory

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"

	"github.com/dnsid-ai/server/components/signer"
)

// Config is the memory block of the signer part in the configuration
// file (ADR 0003). It has no settings.
type Config struct{}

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
