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

package registry_test

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

// TestOperationalKeyJSON is the round trip a store relies on: the key
// marshals to the JWK as accepted and unmarshals back to an equal key,
// checked again on the way in.
func TestOperationalKeyJSON(t *testing.T) {
	raw, thumb := rawJWK(t)
	key, err := registry.ParseOperationalKey(raw)
	require.NoError(t, err)
	assert.False(t, key.IsZero())
	assert.Equal(t, thumb, key.Thumbprint())
	assert.NotEmpty(t, key.KID(), "dnsid-go sends a kid")

	out, err := json.Marshal(key)
	require.NoError(t, err)
	assert.JSONEq(t, string(raw), string(out), "the JWK as accepted")

	var back registry.OperationalKey
	require.NoError(t, json.Unmarshal(out, &back))
	assert.True(t, back.Equal(key))
	assert.Equal(t, thumb, back.Thumbprint())
	assert.Equal(t, key.KID(), back.KID())

	// A key inside a struct, as a store or a response might hold it.
	var holder struct {
		Key registry.OperationalKey `json:"key"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"key":`+string(out)+`}`), &holder))
	assert.True(t, holder.Key.Equal(key))
}

// TestOperationalKeyCompletion is the completion a served key relies on:
// a key sent without a kid gets its RFC 7638 thumbprint (the SHA-256 of
// the required members in lexicographic order, base64url without
// padding), a key sent without an alg gets EdDSA, and a kid or alg the
// agent sent is kept. The completed JSON is what the key marshals to, so
// a store holds it and a reader never sees a key without them.
func TestOperationalKeyCompletion(t *testing.T) {
	bare := testkeys.JWK(t, "ed25519-bare")
	pub := testkeys.Public(t, "ed25519-bare")
	x := base64.RawURLEncoding.EncodeToString(pub)
	thumbprint := testkeys.Thumbprint(t, "ed25519-bare")

	for name, tc := range map[string]struct {
		raw     json.RawMessage
		wantKID string
	}{
		"bare key":         {bare, thumbprint},
		"kid only":         {testkeys.Set(t, bare, "kid", "mine"), "mine"},
		"alg only":         {testkeys.Set(t, bare, "alg", "EdDSA"), thumbprint},
		"kid and alg":      {testkeys.Set(t, testkeys.Set(t, bare, "kid", "mine"), "alg", "EdDSA"), "mine"},
		"empty kid":        {testkeys.Set(t, bare, "kid", ""), thumbprint},
		"with use and ops": {testkeys.Set(t, testkeys.Set(t, bare, "use", "sig"), "key_ops", []string{"verify"}), thumbprint},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := registry.ParseOperationalKey(tc.raw)
			require.NoError(t, err)
			assert.Equal(t, tc.wantKID, key.KID())
			assert.Equal(t, thumbprint, key.Thumbprint())

			out, err := json.Marshal(key)
			require.NoError(t, err)
			var members map[string]any
			require.NoError(t, json.Unmarshal(out, &members))
			assert.Equal(t, tc.wantKID, members["kid"], "the stored JSON carries the kid")
			assert.Equal(t, "EdDSA", members["alg"], "the stored JSON carries the alg")
			assert.Equal(t, x, members["x"], "the key itself is unchanged")
			var sent map[string]any
			require.NoError(t, json.Unmarshal(tc.raw, &sent))
			for member, value := range sent {
				if member != "kid" || value != "" {
					assert.Equalf(t, value, members[member], "member %s is as sent", member)
				}
			}

			var back registry.OperationalKey
			require.NoError(t, json.Unmarshal(out, &back), "the completed key passes the checks again")
			assert.True(t, back.Equal(key), "completion is stable: a completed key re-encodes to itself")
			assert.Equal(t, tc.wantKID, back.KID())
		})
	}
}

// TestOperationalKeyZero: the zero value is no key, marshals to null and
// comes back from null.
func TestOperationalKeyZero(t *testing.T) {
	var zero registry.OperationalKey
	assert.True(t, zero.IsZero())
	assert.Empty(t, zero.Thumbprint())
	assert.Empty(t, zero.KID())
	assert.True(t, zero.Equal(registry.OperationalKey{}))

	out, err := json.Marshal(zero)
	require.NoError(t, err)
	assert.Equal(t, "null", string(out))

	key, _ := publicJWK(t)
	require.NoError(t, json.Unmarshal([]byte("null"), &key))
	assert.True(t, key.IsZero(), "null clears the key")
	other, _ := publicJWK(t)
	assert.False(t, key.Equal(other), "a zero key equals no real key")
}

// TestOperationalKeyUnmarshalChecks: a stored value that fails the checks
// is refused on the way back, so a store cannot hand out a bad key.
func TestOperationalKeyUnmarshalChecks(t *testing.T) {
	for name, raw := range map[string]json.RawMessage{
		"not a key":   json.RawMessage(`{"hello":"world"}`),
		"private":     testkeys.JWK(t, "rfc8037-private"),
		"small order": testkeys.JWK(t, "ed25519-identity"),
	} {
		t.Run(name, func(t *testing.T) {
			var key registry.OperationalKey
			assert.ErrorIs(t, json.Unmarshal(raw, &key), registry.ErrInvalidOperationalKey)
			assert.True(t, key.IsZero())
		})
	}
}

// TestOperationalKeyES256: an ES256 key is accepted as dnsid-go sends it
// and bare, completed with its thumbprint as kid and ES256 as alg, and
// survives the round trip a store makes.
func TestOperationalKeyES256(t *testing.T) {
	for name, wantKID := range map[string]string{
		"p256-a": testkeys.Thumbprint(t, "p256-a"),
		"p256":   testkeys.Thumbprint(t, "p256"),
	} {
		t.Run(name, func(t *testing.T) {
			key, err := registry.ParseOperationalKey(testkeys.JWK(t, name))
			require.NoError(t, err)
			assert.Equal(t, wantKID, key.KID())
			assert.Equal(t, testkeys.Thumbprint(t, name), key.Thumbprint())

			out, err := json.Marshal(key)
			require.NoError(t, err)
			var members map[string]any
			require.NoError(t, json.Unmarshal(out, &members))
			assert.Equal(t, "ES256", members["alg"])
			assert.Equal(t, wantKID, members["kid"])

			var back registry.OperationalKey
			require.NoError(t, json.Unmarshal(out, &back))
			assert.True(t, back.Equal(key))
		})
	}
}
