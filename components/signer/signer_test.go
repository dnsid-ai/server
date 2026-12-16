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

package signer_test

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/signer/file"
	"github.com/dnsid-ai/server/components/signer/memory"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

// checkEntityKey reads the signer's public JWK the way a relying party
// reads the entity key document and checks it against the signer: one
// signing key with its thumbprint as kid and EdDSA as alg, whose bytes
// verify what Sign produces, and whose typed form says the same.
func checkEntityKey(t *testing.T, s registry.EntitySigner) *dnsid.JWK {
	t.Helper()
	public := s.PublicJWK()
	require.False(t, public.IsZero())
	raw, err := json.Marshal(public)
	require.NoError(t, err)
	set, err := dnsid.ParseJWKS([]byte(`{"keys":[` + string(raw) + `]}`))
	require.NoError(t, err)
	key, err := set.CurrentRecordSigningKey(dnsid.DefaultPublishProfile)
	require.NoError(t, err, "dnsid-go's rule for the record-signing key")
	thumbprint, err := key.Thumbprint()
	require.NoError(t, err)
	assert.Equal(t, thumbprint, key.Kid(), "the kid is the RFC 7638 thumbprint")
	assert.Equal(t, thumbprint, public.KID(), "the typed key names the same kid")
	assert.Equal(t, dnsid.JoseAlgEdDSA, key.Alg())

	var members map[string]any
	require.NoError(t, json.Unmarshal(raw, &members))
	assert.NotContains(t, members, "d", "the served key is public")

	sig, err := s.Sign([]byte("message"))
	require.NoError(t, err)
	require.Len(t, sig, ed25519.SignatureSize, "a bare Ed25519 signature")
	pub := testPublic(t, key)
	assert.NoError(t, public.Verify([]byte("message"), sig), "the typed key verifies what Sign produces")
	assert.True(t, ed25519.Verify(pub, []byte("message"), sig))
	return key
}

func testPublic(t *testing.T, key *dnsid.JWK) ed25519.PublicKey {
	t.Helper()
	var members struct {
		X string `json:"x"`
	}
	raw, err := json.Marshal(key.Raw())
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &members))
	return testkeys.PublicFromX(t, members.X)
}

func TestMemorySigner(t *testing.T) {
	a, err := memory.New()
	require.NoError(t, err)
	b, err := memory.New()
	require.NoError(t, err)
	ka, kb := checkEntityKey(t, a), checkEntityKey(t, b)
	assert.NotEqual(t, ka.Kid(), kb.Kid(), "each memory signer has its own key")
}

// TestFileSigner is the restart half on the registry side: the first
// open creates the file with mode 0600 and the second reads the same key.
func TestFileSigner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "entity.jwk")
	first, err := file.Open(path)
	require.NoError(t, err)
	assert.Equal(t, path, first.Path())
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	key := checkEntityKey(t, first)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var members map[string]any
	require.NoError(t, json.Unmarshal(raw, &members))
	assert.Equal(t, "OKP", members["kty"])
	assert.Equal(t, "Ed25519", members["crv"])
	assert.Equal(t, key.Kid(), members["kid"])
	assert.Equal(t, "EdDSA", members["alg"])
	assert.NotEmpty(t, members["d"], "the file holds the private half")

	second, err := file.Open(path)
	require.NoError(t, err)
	assert.Equal(t, key.Kid(), checkEntityKey(t, second).Kid(), "the second start serves the same key")
	assert.True(t, first.PublicJWK().Equal(second.PublicJWK()))
}

// TestFileSignerReadsFixture opens a file holding a known private JWK and
// checks the signer serves and signs with that key.
func TestFileSignerReadsFixture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "entity.jwk")
	require.NoError(t, os.WriteFile(path, testkeys.JWK(t, "ed25519-a-private"), 0o600))
	s, err := file.Open(path)
	require.NoError(t, err)
	key := checkEntityKey(t, s)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), key.Kid())
	sig, err := s.Sign([]byte("record"))
	require.NoError(t, err)
	assert.True(t, ed25519.Verify(testkeys.Public(t, "ed25519-a"), []byte("record"), sig))
}

// TestFileSignerRefusesBadFile checks that a file that is not a private
// Ed25519 JWK fails the open and is left as it is, never replaced.
func TestFileSignerRefusesBadFile(t *testing.T) {
	cases := map[string]json.RawMessage{
		"not JSON":              json.RawMessage(`entity`),
		"a public key":          testkeys.JWK(t, "ed25519-a"),
		"the wrong curve":       testkeys.JWK(t, "x25519"),
		"the wrong type":        testkeys.JWK(t, "p256"),
		"x that does not match": testkeys.Set(t, testkeys.JWK(t, "ed25519-a-private"), "x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "entity.jwk")
			require.NoError(t, os.WriteFile(path, raw, 0o600))
			_, err := file.Open(path)
			require.Error(t, err)
			assert.ErrorContains(t, err, path)
			after, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			assert.Equal(t, []byte(raw), after, "the file is untouched")
		})
	}
}

func TestFileSignerUnreadablePath(t *testing.T) {
	dir := t.TempDir()
	_, err := file.Open(dir)
	assert.Error(t, err, "a directory is not a key file")
}
