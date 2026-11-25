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

package tlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	formatnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

// algEd25519 is the note library's algorithm byte for an Ed25519 key, the
// first byte of a key's encoded part.
const algEd25519 = 0x01

// loadKey reads the note signing key at path, or generates one named
// name and writes it there with mode 0600 when no file exists, creating
// the directory above it. An empty path generates a key for this process
// alone. A file that is not a note signing key is refused and never
// replaced.
func loadKey(path, name string) (string, error) {
	if path == "" {
		skey, _, err := note.GenerateKey(rand.Reader, name)
		if err != nil {
			return "", fmt.Errorf("generating: %w", err)
		}
		return skey, nil
	}
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		skey := strings.TrimSpace(string(raw))
		if _, err := note.NewSigner(skey); err != nil {
			return "", fmt.Errorf("file %s is not a note signing key", path)
		}
		return skey, nil
	case errors.Is(err, fs.ErrNotExist):
	default:
		return "", fmt.Errorf("file: %w", err)
	}

	skey, _, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		return "", fmt.Errorf("generating: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("file: %w", err)
	}
	// O_EXCL, so two starts on one directory cannot both write a key and
	// a second one reads what the first wrote.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return loadKey(path, name)
	}
	if err != nil {
		return "", fmt.Errorf("file: %w", err)
	}
	if _, err := f.WriteString(skey + "\n"); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("file %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("file %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("file %s: %w", path, err)
	}
	return skey, nil
}

// parseKey splits a note signing key, PRIVATE+KEY+<name>+<hash>+<key>,
// into its name and its Ed25519 private key.
func parseKey(skey string) (string, ed25519.PrivateKey, error) {
	parts := strings.SplitN(skey, "+", 5)
	if len(parts) != 5 || parts[0] != "PRIVATE" || parts[1] != "KEY" {
		return "", nil, errors.New("not a note signing key")
	}
	raw, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil {
		return "", nil, errors.New("not a note signing key")
	}
	if len(raw) != 1+ed25519.SeedSize || raw[0] != algEd25519 {
		return "", nil, errors.New("not an Ed25519 note signing key")
	}
	return parts[2], ed25519.NewKeyFromSeed(raw[1:]), nil
}

// verifierKey returns the note verifier key for a note signing key.
func verifierKey(skey string) (string, error) {
	name, priv, err := parseKey(skey)
	if err != nil {
		return "", err
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return "", errors.New("not an Ed25519 key")
	}
	return note.NewEd25519VerifierKey(name, pub)
}

// cosigner signs a checkpoint as a cosignature/v1 witness
// (c2sp.org/tlog-cosignature), whose signature carries the time of
// signing for a verifier's freshness rule. It exists because the formats
// library's signer reads the wall clock, which a test cannot set.
type cosigner struct {
	name        string
	hash        uint32
	priv        ed25519.PrivateKey
	now         func() time.Time
	verifierKey string
}

// newCosigner builds the witness over a note signing key. Its name and
// key hash come from the formats library's cosignature/v1 verifier for
// the same key, so what it signs is what that verifier checks.
func newCosigner(skey string, now func() time.Time) (*cosigner, error) {
	_, priv, err := parseKey(skey)
	if err != nil {
		return nil, err
	}
	vkey, err := verifierKey(skey)
	if err != nil {
		return nil, err
	}
	cosigKey, err := formatnote.VKeyToCosignatureV1(vkey)
	if err != nil {
		return nil, err
	}
	verifier, err := formatnote.NewVerifierForCosignatureV1(cosigKey)
	if err != nil {
		return nil, err
	}
	return &cosigner{name: verifier.Name(), hash: verifier.KeyHash(), priv: priv, now: now, verifierKey: cosigKey}, nil
}

func (c *cosigner) Name() string    { return c.name }
func (c *cosigner) KeyHash() uint32 { return c.hash }

// Sign returns the cosignature/v1 signature over msg: the timestamp, then
// the Ed25519 signature over "cosignature/v1", the timestamp line and
// the note's text.
func (c *cosigner) Sign(msg []byte) ([]byte, error) {
	t := uint64(c.now().Unix())
	signed := fmt.Appendf(nil, "cosignature/v1\ntime %d\n%s", t, msg)
	sig := binary.BigEndian.AppendUint64(make([]byte, 0, 8+ed25519.SignatureSize), t)
	return append(sig, ed25519.Sign(c.priv, signed)...), nil
}
