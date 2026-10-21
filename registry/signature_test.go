package registry_test

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// signed returns a key provider, its operational key as the registry
// holds it, and the provider's signature over message as raw bytes.
func signed(t *testing.T, message string) (*dnsid.LocalKeyProvider, registry.OperationalKey, []byte) {
	t.Helper()
	keys := dnsid.GenerateEd25519KeyProvider()
	raw, err := json.Marshal(keys.JWK())
	require.NoError(t, err)
	key, err := registry.ParseOperationalKey(raw)
	require.NoError(t, err)
	sig, err := keys.Sign([]byte(message))
	require.NoError(t, err)
	return keys, key, sig.Signature
}

// TestParseSignature is the wire shape: unpadded base64url as the SDK
// sends it, padded base64url tolerated, and the signature verifies with
// the key that made it over the message it signed and nothing else.
func TestParseSignature(t *testing.T) {
	_, key, raw := signed(t, "nonce")
	for name, text := range map[string]string{
		"unpadded": base64.RawURLEncoding.EncodeToString(raw),
		"padded":   base64.URLEncoding.EncodeToString(raw),
	} {
		t.Run(name, func(t *testing.T) {
			sig, err := registry.ParseSignature(text)
			require.NoError(t, err)
			assert.False(t, sig.IsZero())
			assert.Equal(t, base64.RawURLEncoding.EncodeToString(raw), sig.String(), "String is the unpadded form")
			assert.True(t, sig.Verify(key, []byte("nonce")))
			assert.False(t, sig.Verify(key, []byte("another")), "another message")
			_, other, _ := signed(t, "nonce")
			assert.False(t, sig.Verify(other, []byte("nonce")), "another key")
			assert.False(t, sig.Verify(registry.OperationalKey{}, []byte("nonce")), "the zero key")
		})
	}
}

// TestParseSignatureRefusals is every shape ParseSignature refuses, each
// ErrInvalidSignature: text that is not base64url, the wrong size, and
// an R half that is no usable curve point, which crypto/ed25519 would
// not refuse on its own: the identity point as R with S = 0 is the
// shape that verifies over anything for a small-order key.
func TestParseSignatureRefusals(t *testing.T) {
	_, _, raw := signed(t, "nonce")
	right := base64.RawURLEncoding.EncodeToString(raw)
	for name, text := range map[string]string{
		"empty":              "",
		"not base64":         "!!!",
		"standard base64":    base64.StdEncoding.EncodeToString(append([]byte{0xfb, 0xff}, raw[2:]...)),
		"too short":          "AAAA",
		"truncated":          right[:len(right)-4],
		"too long":           base64.RawURLEncoding.EncodeToString(append(raw, 0)),
		"identity R, zero S": base64.RawURLEncoding.EncodeToString(append([]byte{1}, make([]byte, 63)...)),
		"all zero":           base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
	} {
		t.Run(name, func(t *testing.T) {
			sig, err := registry.ParseSignature(text)
			assert.ErrorIs(t, err, registry.ErrInvalidSignature)
			assert.True(t, sig.IsZero())
		})
	}
}

// TestSignatureZero: the zero value is no signature, verifies nothing
// and prints as nothing.
func TestSignatureZero(t *testing.T) {
	_, key, _ := signed(t, "nonce")
	var zero registry.Signature
	assert.True(t, zero.IsZero())
	assert.False(t, zero.Verify(key, []byte("nonce")))
	assert.Empty(t, zero.String())
}
