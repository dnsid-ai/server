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

// Package file is the signer plugin whose entity key is one private
// Ed25519 JWK in a file under the data directory, so the same key signs
// across restarts.
package file

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/server/components/signer"
)

// Config is the file block of the signer part in the configuration file
// (ADR 0003). The composition root decodes the block into it and passes
// Path to Open.
type Config struct {
	// Path is the key file. Empty means a file named by the composition
	// root under the data directory.
	Path string `yaml:"path"`
}

// Signer is an entity key kept in a file.
type Signer struct {
	*signer.Ed25519
	path string
}

// Open reads the private JWK at path, or generates a key and writes it
// there with mode 0600 when no file exists, creating the directory above
// it. It returns an error for a file that is not a private Ed25519 JWK,
// so a corrupt or foreign file is never replaced.
func Open(path string) (*Signer, error) {
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		priv, err := parsePrivateJWK(raw)
		if err != nil {
			return nil, fmt.Errorf("signer: entity key file %s: %w", path, err)
		}
		s, err := signer.NewEd25519(priv)
		if err != nil {
			return nil, fmt.Errorf("signer: entity key file %s: %w", path, err)
		}
		return &Signer{Ed25519: s, path: path}, nil
	case errors.Is(err, fs.ErrNotExist):
	default:
		return nil, fmt.Errorf("signer: entity key file: %w", err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("signer: generating the entity key: %w", err)
	}
	s, err := signer.NewEd25519(priv)
	if err != nil {
		return nil, err
	}
	raw, err = privateJWK(priv, s.KID())
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("signer: entity key file: %w", err)
	}
	// O_EXCL, so two starts on one directory cannot both write a key and
	// a second one reads what the first wrote.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return Open(path)
	}
	if err != nil {
		return nil, fmt.Errorf("signer: entity key file: %w", err)
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("signer: entity key file %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("signer: entity key file %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("signer: entity key file %s: %w", path, err)
	}
	return &Signer{Ed25519: s, path: path}, nil
}

// Path is the file the key is kept in.
func (s *Signer) Path() string { return s.path }

// ApplyLogger warns on logger that the key is stored unencrypted.
func (s *Signer) ApplyLogger(logger *slog.Logger) {
	logger.Warn("signer is file: the entity key is stored unencrypted in " + s.path + ", so anyone who can read it can sign records in the entity's name")
}

// privateJWK encodes priv as a private OKP JWK with d, the seed, and x,
// plus the kid and alg the public half is served with.
func privateJWK(priv ed25519.PrivateKey, kid string) ([]byte, error) {
	key, err := jwk.Import(priv)
	if err != nil {
		return nil, fmt.Errorf("signer: entity key: %w", err)
	}
	if err := key.Set(jwk.KeyIDKey, kid); err != nil {
		return nil, fmt.Errorf("signer: entity key: %w", err)
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.EdDSA()); err != nil {
		return nil, fmt.Errorf("signer: entity key: %w", err)
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("signer: entity key: %w", err)
	}
	return raw, nil
}

// parsePrivateJWK reads a private Ed25519 JWK and returns the key, with
// x checked against d so a file edited by hand cannot serve a public key
// that does not match what signs.
func parsePrivateJWK(raw []byte) (ed25519.PrivateKey, error) {
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, err
	}
	okp, ok := key.(jwk.OKPPrivateKey)
	if !ok {
		return nil, errors.New("not a private OKP JWK")
	}
	if crv, ok := okp.Crv(); !ok || crv != jwa.Ed25519() {
		return nil, fmt.Errorf("curve %s is not Ed25519", crv)
	}
	var priv ed25519.PrivateKey
	if err := jwk.Export(key, &priv); err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%d-byte private key", len(priv))
	}
	x, _ := okp.X()
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || !pub.Equal(ed25519.PublicKey(x)) {
		return nil, errors.New("x does not match d")
	}
	return priv, nil
}
