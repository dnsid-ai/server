package registry_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// TestOperationalKeyJSON is the round trip a store relies on: the key
// marshals to the JWK as accepted and unmarshals back to an equal key,
// checked again on the way in.
func TestOperationalKeyJSON(t *testing.T) {
	raw, pub := rawJWK(t)
	key, err := registry.ParseOperationalKey(raw)
	require.NoError(t, err)
	assert.False(t, key.IsZero())
	assert.Equal(t, pub, key.Public())
	assert.NotEmpty(t, key.KID(), "dnsid-go sends a kid")

	out, err := json.Marshal(key)
	require.NoError(t, err)
	assert.JSONEq(t, string(raw), string(out), "the JWK as accepted")

	var back registry.OperationalKey
	require.NoError(t, json.Unmarshal(out, &back))
	assert.True(t, back.Equal(key))
	assert.Equal(t, pub, back.Public())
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
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	x := base64.RawURLEncoding.EncodeToString(pub)
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	thumbprint := base64.RawURLEncoding.EncodeToString(sum[:])

	for name, tc := range map[string]struct {
		raw     string
		wantKID string
	}{
		"bare key":         {`{"kty":"OKP","crv":"Ed25519","x":"` + x + `"}`, thumbprint},
		"kid only":         {`{"kty":"OKP","crv":"Ed25519","x":"` + x + `","kid":"mine"}`, "mine"},
		"alg only":         {`{"kty":"OKP","crv":"Ed25519","x":"` + x + `","alg":"EdDSA"}`, thumbprint},
		"kid and alg":      {`{"kty":"OKP","crv":"Ed25519","x":"` + x + `","kid":"mine","alg":"EdDSA"}`, "mine"},
		"empty kid":        {`{"kty":"OKP","crv":"Ed25519","x":"` + x + `","kid":""}`, thumbprint},
		"with use and ops": {`{"kty":"OKP","crv":"Ed25519","x":"` + x + `","use":"sig","key_ops":["verify"]}`, thumbprint},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := registry.ParseOperationalKey(json.RawMessage(tc.raw))
			require.NoError(t, err)
			assert.Equal(t, tc.wantKID, key.KID())
			assert.Equal(t, pub, key.Public())

			out, err := json.Marshal(key)
			require.NoError(t, err)
			var members map[string]any
			require.NoError(t, json.Unmarshal(out, &members))
			assert.Equal(t, tc.wantKID, members["kid"], "the stored JSON carries the kid")
			assert.Equal(t, "EdDSA", members["alg"], "the stored JSON carries the alg")
			assert.Equal(t, x, members["x"], "the key itself is unchanged")
			var sent map[string]any
			require.NoError(t, json.Unmarshal([]byte(tc.raw), &sent))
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
	assert.Nil(t, zero.Public())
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
	for name, raw := range map[string]string{
		"not a key":   `{"hello":"world"}`,
		"private":     `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}`,
		"small order": `{"kty":"OKP","crv":"Ed25519","x":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var key registry.OperationalKey
			assert.ErrorIs(t, json.Unmarshal([]byte(raw), &key), registry.ErrInvalidOperationalKey)
			assert.True(t, key.IsZero())
		})
	}
}
