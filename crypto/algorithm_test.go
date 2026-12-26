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

package crypto_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"math/big"
	"testing"

	"filippo.io/edwards25519"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/crypto"
	"github.com/dnsid-ai/server/testkeys"
)

// p256Private is the p256-a fixture's private key.
func p256Private(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := jwk.ParseKey(testkeys.JWK(t, "p256-a-private"))
	require.NoError(t, err)
	var priv ecdsa.PrivateKey
	require.NoError(t, jwk.Export(key, &priv))
	return &priv
}

// signES256 signs payload with priv in the JOSE encoding, r then s, each
// 32 bytes, with s replaced by its negation when high is set.
func signES256(t *testing.T, priv *ecdsa.PrivateKey, payload []byte, high bool) []byte {
	t.Helper()
	digest := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	require.NoError(t, err)
	n := elliptic.P256().Params().N
	if low := s.Cmp(new(big.Int).Rsh(n, 1)) <= 0; low == high {
		s.Sub(n, s)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

// TestKeyAlgorithm: each key type and curve the table holds names its
// algorithm, and every other key, or one whose alg names another, is
// refused.
func TestKeyAlgorithm(t *testing.T) {
	for name, want := range map[string]jwa.SignatureAlgorithm{
		"ed25519-a":    jwa.EdDSA(),
		"ed25519-bare": jwa.EdDSA(),
		"p256-a":       jwa.ES256(),
		"p256":         jwa.ES256(),
	} {
		got, err := crypto.KeyAlgorithm(testkeys.Key(t, name))
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}

	for name, raw := range map[string][]byte{
		"X25519":             testkeys.JWK(t, "x25519"),
		"P-384":              testkeys.JWK(t, "p384"),
		"EC with alg EdDSA":  testkeys.Set(t, testkeys.JWK(t, "p256-a"), "alg", "EdDSA"),
		"OKP with alg ES256": testkeys.Set(t, testkeys.JWK(t, "ed25519-a"), "alg", "ES256"),
		"private ES256":      testkeys.JWK(t, "p256-a-private"),
		"private Ed25519":    testkeys.JWK(t, "ed25519-a-private"),
		"symmetric":          testkeys.JWK(t, "oct"),
	} {
		key, err := jwk.ParseKey(raw)
		require.NoError(t, err, name)
		_, err = crypto.KeyAlgorithm(key)
		assert.ErrorIs(t, err, crypto.ErrUnsupportedKey, name)
	}

	_, err := crypto.KeyAlgorithm(testkeys.Key(t, "ed25519-identity"))
	assert.ErrorIs(t, err, crypto.ErrInvalidPoint, "a small-order Ed25519 point")
	_, err = jwk.ParseKey(testkeys.JWK(t, "p256-offcurve"))
	assert.Error(t, err, "jwx refuses a P-256 point off the curve when it parses the key")
}

// TestVerify: each algorithm verifies its own signature in its JOSE
// encoding, and refuses another key's, a changed payload and, for ES256,
// an ASN.1 DER signature. A high s verifies, as dnsid-go accepts one.
func TestVerify(t *testing.T) {
	payload := []byte("dnsid-server: a payload")

	es256 := testkeys.Key(t, "p256-a")
	priv := p256Private(t)
	low := signES256(t, priv, payload, false)
	assert.NoError(t, crypto.Verify(es256, payload, low), "low s")
	assert.NoError(t, crypto.Verify(es256, payload, signES256(t, priv, payload, true)), "high s")
	assert.ErrorIs(t, crypto.Verify(es256, []byte("another payload"), low), crypto.ErrInvalidSignature)
	assert.ErrorIs(t, crypto.Verify(testkeys.Key(t, "p256"), payload, low), crypto.ErrInvalidSignature, "another P-256 key")
	digest := sha256.Sum256(payload)
	der, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	require.NoError(t, err)
	assert.ErrorIs(t, crypto.Verify(es256, payload, der), crypto.ErrInvalidSignature, "DER")
	assert.ErrorIs(t, crypto.Verify(es256, payload, low[:63]), crypto.ErrInvalidSignature, "short")

	eddsa := testkeys.Key(t, "ed25519-a")
	sig := ed25519.Sign(testkeys.Private(t, "ed25519-a-private"), payload)
	assert.NoError(t, crypto.Verify(eddsa, payload, sig))
	assert.ErrorIs(t, crypto.Verify(eddsa, []byte("another payload"), sig), crypto.ErrInvalidSignature)
	assert.ErrorIs(t, crypto.Verify(testkeys.Key(t, "ed25519-b"), payload, sig), crypto.ErrInvalidSignature, "another Ed25519 key")
	assert.ErrorIs(t, crypto.Verify(es256, payload, sig), crypto.ErrInvalidSignature, "an Ed25519 signature against an ES256 key")

	assert.ErrorIs(t, crypto.Verify(testkeys.Key(t, "p384"), payload, low), crypto.ErrUnsupportedKey)
	assert.ErrorIs(t, crypto.Verify(nil, payload, low), crypto.ErrUnsupportedKey)
}

// TestThumbprintEC: an EC key's thumbprint is its kid as dnsid-go sends
// it, and a private key's is its public half's.
func TestThumbprintEC(t *testing.T) {
	public, err := crypto.Thumbprint(testkeys.Key(t, "p256-a"))
	require.NoError(t, err)
	kid, ok := testkeys.Key(t, "p256-a").KeyID()
	require.True(t, ok)
	assert.Equal(t, kid, public)

	key, err := jwk.ParseKey(testkeys.JWK(t, "p256-a-private"))
	require.NoError(t, err)
	private, err := crypto.Thumbprint(key)
	require.NoError(t, err)
	assert.Equal(t, public, private)
}

// TestVerifyEd25519Points: Verify refuses the identity-point forgery and
// a small-order R under a real key, both of which ed25519.Verify accepts.
func TestVerifyEd25519Points(t *testing.T) {
	payload := []byte("any message at all")

	forged := make([]byte, ed25519.SignatureSize)
	forged[0] = 0x01 // R is the identity, S is zero
	require.True(t, ed25519.Verify(testkeys.Public(t, "ed25519-identity"), payload, forged))
	err := crypto.Verify(testkeys.Key(t, "ed25519-identity"), payload, forged)
	assert.ErrorIs(t, err, crypto.ErrInvalidSignature, "a small-order key")
	assert.ErrorIs(t, err, crypto.ErrInvalidPoint, "a small-order key")

	// With R the identity, S = k·a satisfies [S]B = R + [k]A for the real
	// key A = [a]B, where k = H(R || A || M).
	priv := testkeys.Private(t, "ed25519-a-private")
	pub := priv.Public().(ed25519.PublicKey)
	h := sha512.Sum512(priv.Seed())
	a, err := edwards25519.NewScalar().SetBytesWithClamping(h[:32])
	require.NoError(t, err)
	identity := edwards25519.NewIdentityPoint().Bytes()
	k, err := edwards25519.NewScalar().SetUniformBytes(sha512Of(identity, pub, payload))
	require.NoError(t, err)
	smallR := append(identity, edwards25519.NewScalar().Multiply(k, a).Bytes()...)
	require.True(t, ed25519.Verify(pub, payload, smallR))
	err = crypto.Verify(testkeys.Key(t, "ed25519-a"), payload, smallR)
	assert.ErrorIs(t, err, crypto.ErrInvalidSignature, "a small-order R")
	assert.ErrorIs(t, err, crypto.ErrInvalidPoint, "a small-order R")

	assert.ErrorIs(t, crypto.Verify(testkeys.Key(t, "ed25519-a"), payload, smallR[:31]), crypto.ErrInvalidSignature, "short")
}

func sha512Of(parts ...[]byte) []byte {
	h := sha512.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
