// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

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
