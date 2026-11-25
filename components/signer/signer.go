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

// Package signer holds what every entity signer plugin shares: the
// Ed25519 key that signs and its public JWK. Each plugin is a package
// below it, as file and memory are.
package signer

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/dnsid-ai/server/registry"
)

// Ed25519 is a registry.EntitySigner over an Ed25519 private key and its
// public JWK, built once.
type Ed25519 struct {
	priv ed25519.PrivateKey
	key  registry.PublicJWK
}

// NewEd25519 builds a signer over priv, giving the public key its RFC
// 7638 thumbprint as kid and EdDSA as alg.
func NewEd25519(priv ed25519.PrivateKey) (*Ed25519, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("signer: entity key: %d-byte private key", len(priv))
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("signer: entity key: not an Ed25519 key")
	}
	public, err := registry.NewPublicJWK(pub)
	if err != nil {
		return nil, fmt.Errorf("signer: entity key: %w", err)
	}
	return &Ed25519{priv: priv, key: public}, nil
}

// PublicJWK implements registry.EntitySigner.
func (s *Ed25519) PublicJWK() registry.PublicJWK { return s.key }

// Sign implements registry.EntitySigner.
func (s *Ed25519) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, message), nil
}

// KID returns the key's RFC 7638 thumbprint, the kid the document serves.
func (s *Ed25519) KID() string { return s.key.KID() }
