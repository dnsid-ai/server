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

package testkeys_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/testkeys"
)

// TestFixturesAreDescribed checks that every key file has a row in the
// README, so a reader can tell what a name means.
func TestFixturesAreDescribed(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("keys", "README.md"))
	require.NoError(t, err)
	files, err := filepath.Glob(filepath.Join("keys", "*.json"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".json")
		assert.Containsf(t, string(readme), "`"+filepath.Base(file)+"`", "keys/README.md does not describe %s", name)
		var m map[string]any
		assert.NoErrorf(t, json.Unmarshal(testkeys.JWK(t, name), &m), "%s is not a JSON object", name)
	}
}

// TestPrivateMatchesPublic checks that a private fixture's d and x agree,
// and that the same key is in its public file.
func TestPrivateMatchesPublic(t *testing.T) {
	for private, public := range map[string]string{
		"ed25519-a-private": "ed25519-a",
		"rfc8037-private":   "rfc8037-public",
	} {
		priv := testkeys.Private(t, private)
		assert.Equal(t, testkeys.Public(t, public), priv.Public(), private)
	}
}

// TestThumbprintIsTheKid checks that the keys sent as dnsid-go sends them
// carry their RFC 7638 thumbprint as kid.
func TestThumbprintIsTheKid(t *testing.T) {
	for _, name := range []string{"ed25519-a", "ed25519-b"} {
		var key struct {
			Kid string `json:"kid"`
		}
		require.NoError(t, json.Unmarshal(testkeys.JWK(t, name), &key))
		assert.Equal(t, testkeys.Thumbprint(t, name), key.Kid, name)
	}
}

func TestSetAndDelete(t *testing.T) {
	decode := func(raw json.RawMessage) map[string]any {
		var m map[string]any
		require.NoError(t, json.Unmarshal(raw, &m))
		return m
	}
	bare := testkeys.JWK(t, "ed25519-bare")
	got := decode(testkeys.Set(t, bare, "kid", "mine"))
	assert.Equal(t, "mine", got["kid"])
	assert.Len(t, got, 4, "the other members are kept")
	assert.Equal(t, []any{"verify"}, decode(testkeys.Set(t, bare, "key_ops", []string{"verify"}))["key_ops"])
	got = decode(testkeys.Delete(t, testkeys.JWK(t, "ed25519-a"), "kid"))
	assert.NotContains(t, got, "kid")
	assert.Equal(t, "EdDSA", got["alg"])
}
