package registry

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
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
