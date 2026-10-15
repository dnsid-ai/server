package registry

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
)

// ed25519JWK returns a fresh Ed25519 key and its public JWK document.
func ed25519JWK(t *testing.T) (ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	return priv, fmt.Appendf(nil, `{"kty":"OKP","crv":"Ed25519","x":%q,"kid":"k1","alg":"EdDSA","use":"sig"}`, x)
}

// p256JWK returns a fresh P-256 key and its public JWK document.
func p256JWK(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := priv.PublicKey.Bytes() // 0x04 || x || y
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(point[1:33])
	y := base64.RawURLEncoding.EncodeToString(point[33:])
	return priv, fmt.Appendf(nil, `{"kty":"EC","crv":"P-256","x":%q,"y":%q,"alg":"ES256"}`, x, y)
}

func TestParsePublicKey(t *testing.T) {
	_, okp := ed25519JWK(t)
	_, ec := p256JWK(t)
	tests := []struct {
		name    string
		jwk     string
		wantErr bool
	}{
		{"ed25519", string(okp), false},
		{"p-256", string(ec), false},
		{"not json", `{"kty":`, true},
		{"empty object", `{}`, true},
		{"private ed25519", `{"kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, true},
		{"rsa", `{"kty":"RSA","n":"AQAB","e":"AQAB"}`, true},
		{"unknown curve", `{"kty":"EC","crv":"P-384","x":"AA","y":"AA"}`, true},
		{"ed25519 short x", `{"kty":"OKP","crv":"Ed25519","x":"AAAA"}`, true},
		{"ed25519 x not base64url", `{"kty":"OKP","crv":"Ed25519","x":"!!!!"}`, true},
		{"p-256 off curve", `{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, true},
		{"p-256 missing y", `{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parsePublicKey([]byte(tt.jwk))
			if (err != nil) != tt.wantErr {
				t.Fatalf("parsePublicKey error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("error %v does not match ErrInvalidKey", err)
			}
		})
	}
}

func TestVerifySignature(t *testing.T) {
	edPriv, edJWK := ed25519JWK(t)
	ecPriv, ecJWK := p256JWK(t)
	msg := []byte("the-nonce")
	edSig := ed25519.Sign(edPriv, msg)
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, ecPriv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	ecSig := make([]byte, 64)
	r.FillBytes(ecSig[:32])
	s.FillBytes(ecSig[32:])
	_, otherJWK := ed25519JWK(t)

	tests := []struct {
		name    string
		jwk     []byte
		msg     []byte
		sig     []byte
		wantErr error
	}{
		{"ed25519 verifies", edJWK, msg, edSig, nil},
		{"p-256 verifies", ecJWK, msg, ecSig, nil},
		{"ed25519 wrong message", edJWK, []byte("other"), edSig, ErrSignatureInvalid},
		{"ed25519 wrong key", otherJWK, msg, edSig, ErrSignatureInvalid},
		{"ed25519 truncated", edJWK, msg, edSig[:63], ErrSignatureInvalid},
		{"ed25519 empty", edJWK, msg, nil, ErrSignatureInvalid},
		{"p-256 wrong message", ecJWK, []byte("other"), ecSig, ErrSignatureInvalid},
		{"p-256 wrong length", ecJWK, msg, ecSig[:63], ErrSignatureInvalid},
		{"p-256 signature under ed25519 key", edJWK, msg, ecSig, ErrSignatureInvalid},
		{"invalid key", []byte(`{}`), msg, edSig, ErrInvalidKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := verifySignature(tt.jwk, tt.msg, tt.sig)
			if tt.wantErr == nil && err != nil {
				t.Fatalf("verifySignature = %v, want nil", err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("verifySignature = %v, want %v", err, tt.wantErr)
			}
		})
	}
}
