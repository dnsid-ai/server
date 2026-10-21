package crypto_test

import (
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/crypto"
)

// The vectors below are libsodium's: the small-order blacklist from
// ge25519_has_small_order in src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c
// and the encodings from test/default/core_ed25519.c.
//
// ISC License
//
// Copyright (c) 2013-2019
// Frank Denis <j at pureftpd dot org>
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
//
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
// ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
// ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
// OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

var ff30 = [30]byte{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
}

// point builds a 32-byte encoding from its first byte, a filler for the
// middle thirty, and its last byte.
func point(first byte, middle [30]byte, last byte) []byte {
	b := make([]byte, 32)
	b[0] = first
	copy(b[1:31], middle[:])
	b[31] = last
	return b
}

// smallOrder is libsodium's blacklist: the seven encodings of the eight
// torsion points, two of them non-canonical.
var smallOrder = map[string][]byte{
	"0 (order 4)":   point(0x00, [30]byte{}, 0x00),
	"1 (order 1)":   point(0x01, [30]byte{}, 0x00),
	"order 8, y=26": {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	"order 8, y=c7": {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
	"p-1 (order 2)": point(0xec, ff30, 0x7f),
	"p (order 4)":   point(0xed, ff30, 0x7f),
	"p+1 (order 1)": point(0xee, ff30, 0x7f),
}

func TestCheckPointAcceptsAKey(t *testing.T) {
	for range 16 {
		pub, _, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		assert.NoError(t, crypto.CheckEd25519Point(pub))
	}
	assert.NoError(t, crypto.CheckEd25519Point(point(0xe4, ff30, 0x7f)), "the largest canonical y")
	assert.NoError(t, crypto.CheckEd25519Point(point(0x58, [30]byte{0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66}, 0x66)), "the base point")
}

func TestCheckPointRefusesSmallOrder(t *testing.T) {
	for name, b := range smallOrder {
		t.Run(name, func(t *testing.T) {
			err := crypto.CheckEd25519Point(b)
			require.ErrorIs(t, err, crypto.ErrInvalidPoint)
			t.Log(err)
		})
		// The same point with the other sign of x, when that is a
		// distinct canonical encoding, is also of small order.
		flipped := append([]byte(nil), b...)
		flipped[31] ^= 0x80
		t.Run(name+" sign flipped", func(t *testing.T) {
			assert.ErrorIs(t, crypto.CheckEd25519Point(flipped), crypto.ErrInvalidPoint)
		})
	}
}

func TestCheckPointReasons(t *testing.T) {
	cases := map[string]struct {
		b    []byte
		want string
	}{
		"identity":          {point(0x01, [30]byte{}, 0x00), "small order"},
		"negative zero":     {point(0x01, [30]byte{}, 0x80), "non-canonical"},
		"y = p":             {point(0xed, ff30, 0x7f), "non-canonical"},
		"y = p+9, on curve": {point(0xf6, ff30, 0x7f), "non-canonical"},
		"y = p+8, no point": {point(0xf5, ff30, 0x7f), "not on the curve"},
		"short":             {[]byte{1, 2, 3}, "3 bytes"},
		"long":              {make([]byte, 33), "33 bytes"},
		"nil":               {nil, "0 bytes"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := crypto.CheckEd25519Point(tc.b)
			require.ErrorIs(t, err, crypto.ErrInvalidPoint)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

// TestIdentityPointForgery is why the check exists: without it,
// crypto/ed25519 accepts a signature over any message for the identity
// point, made with no private key.
func TestIdentityPointForgery(t *testing.T) {
	pub := point(0x01, [30]byte{}, 0x00)
	sig := make([]byte, ed25519.SignatureSize)
	sig[0] = 0x01 // R is the identity, S is zero
	assert.True(t, ed25519.Verify(pub, []byte("any message at all"), sig), "the standard library accepts the forgery")
	assert.ErrorIs(t, crypto.CheckEd25519Point(pub), crypto.ErrInvalidPoint, "CheckEd25519Point refuses the key")
	assert.ErrorIs(t, crypto.CheckEd25519Point(sig[:32]), crypto.ErrInvalidPoint, "and the signature's R")
}
