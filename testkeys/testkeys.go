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

// Package testkeys holds the key material tests share: pre-generated JWKs
// under keys/, loaded by file name, so a test reads as "ed25519-bare"
// rather than as base64. keys/README.md says what each file is.
package testkeys

import (
	"crypto/ed25519"
	"embed"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/crypto"
)

//go:embed keys/*.json
var files embed.FS

// JWK returns the fixture named name, the file keys/<name>.json, as the
// JSON it holds.
func JWK(tb testing.TB, name string) json.RawMessage {
	tb.Helper()
	raw, err := files.ReadFile("keys/" + name + ".json")
	require.NoErrorf(tb, err, "no fixture %q under testkeys/keys", name)
	return json.RawMessage(raw)
}

// Public returns the Ed25519 public key an OKP fixture carries in x.
func Public(tb testing.TB, name string) ed25519.PublicKey {
	tb.Helper()
	pub, err := base64.RawURLEncoding.DecodeString(member(tb, name, "x"))
	require.NoErrorf(tb, err, "fixture %q: x is not base64url", name)
	require.Lenf(tb, pub, ed25519.PublicKeySize, "fixture %q: x is not an Ed25519 public key", name)
	return pub
}

// PublicFromX returns the Ed25519 public key an x member holds, for a key
// a test got from somewhere other than a fixture.
func PublicFromX(tb testing.TB, x string) ed25519.PublicKey {
	tb.Helper()
	pub, err := base64.RawURLEncoding.DecodeString(x)
	require.NoError(tb, err, "x is not base64url")
	require.Len(tb, pub, ed25519.PublicKeySize, "x is not an Ed25519 public key")
	return pub
}

// Private returns the Ed25519 private key a fixture carries in d, checked
// against its x.
func Private(tb testing.TB, name string) ed25519.PrivateKey {
	tb.Helper()
	seed, err := base64.RawURLEncoding.DecodeString(member(tb, name, "d"))
	require.NoErrorf(tb, err, "fixture %q: d is not base64url", name)
	require.Lenf(tb, seed, ed25519.SeedSize, "fixture %q: d is not an Ed25519 seed", name)
	priv := ed25519.NewKeyFromSeed(seed)
	pub, ok := priv.Public().(ed25519.PublicKey)
	require.True(tb, ok)
	require.Equalf(tb, Public(tb, name), pub, "fixture %q: d and x disagree", name)
	return priv
}

// Key returns the public half of the fixture named name as a parsed JWK,
// whatever its key type.
func Key(tb testing.TB, name string) jwk.Key {
	tb.Helper()
	key, err := jwk.ParseKey(JWK(tb, name))
	require.NoErrorf(tb, err, "fixture %q is not a JWK", name)
	public, err := jwk.PublicKeyOf(key)
	require.NoErrorf(tb, err, "fixture %q has no public key", name)
	return public
}

// Thumbprint returns the RFC 7638 thumbprint of a fixture, base64url
// without padding.
func Thumbprint(tb testing.TB, name string) string {
	tb.Helper()
	thumb, err := crypto.Thumbprint(Key(tb, name))
	require.NoErrorf(tb, err, "fixture %q", name)
	return thumb
}

// Set returns raw, a JWK, with member set to value, for a case that
// differs from a fixture by one member.
func Set(tb testing.TB, raw json.RawMessage, member string, value any) json.RawMessage {
	tb.Helper()
	m := members(tb, raw)
	encoded, err := json.Marshal(value)
	require.NoError(tb, err)
	m[member] = encoded
	return encode(tb, m)
}

// Delete returns raw, a JWK, without member.
func Delete(tb testing.TB, raw json.RawMessage, member string) json.RawMessage {
	tb.Helper()
	m := members(tb, raw)
	delete(m, member)
	return encode(tb, m)
}

func member(tb testing.TB, name, key string) string {
	tb.Helper()
	var value string
	raw, ok := members(tb, JWK(tb, name))[key]
	require.Truef(tb, ok, "fixture %q has no %s", name, key)
	require.NoErrorf(tb, json.Unmarshal(raw, &value), "fixture %q: %s is not a string", name, key)
	return value
}

func members(tb testing.TB, raw json.RawMessage) map[string]json.RawMessage {
	tb.Helper()
	var m map[string]json.RawMessage
	require.NoError(tb, json.Unmarshal(raw, &m), "not a JSON object")
	return m
}

func encode(tb testing.TB, m map[string]json.RawMessage) json.RawMessage {
	tb.Helper()
	out, err := json.Marshal(m)
	require.NoError(tb, err)
	return out
}
