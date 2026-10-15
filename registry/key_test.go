package registry

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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
			err := VerifySignature(tt.jwk, tt.msg, tt.sig)
			if tt.wantErr == nil && err != nil {
				t.Fatalf("VerifySignature = %v, want nil", err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("VerifySignature = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// TestThumbprint checks the RFC 7638 computation against the Ed25519
// example of RFC 8037 appendix A.3, and that a P-256 key's thumbprint
// changes with y, so the member is in the input.
func TestThumbprint(t *testing.T) {
	const rfc8037 = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"other","use":"sig"}`
	got, err := Thumbprint([]byte(rfc8037))
	if err != nil {
		t.Fatal(err)
	}
	if want := "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"; got != want {
		t.Fatalf("Thumbprint = %q, want the RFC 8037 value %q", got, want)
	}
	_, ec := p256JWK(t)
	_, ec2 := p256JWK(t)
	a, err := Thumbprint(ec)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Thumbprint(ec2)
	if err != nil {
		t.Fatal(err)
	}
	if a == b || len(a) != 43 {
		t.Fatalf("P-256 thumbprints %q and %q", a, b)
	}
	if _, err := Thumbprint([]byte(`{"kty":"RSA","n":"AQAB","e":"AQAB"}`)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("RSA thumbprint error = %v, want ErrInvalidKey", err)
	}
}

func TestPublishedKey(t *testing.T) {
	_, okp := ed25519JWK(t) // carries kid "k1", alg EdDSA, use sig
	_, ec := p256JWK(t)     // carries alg ES256, no kid
	tests := []struct {
		name    string
		raw     string
		wantAlg string
		keep    []string // members served verbatim
	}{
		{"ed25519", string(okp), AlgEdDSA, []string{"kty", "crv", "x", "use"}},
		{"ed25519 with wrong alg and extra member", `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","alg":"ES256","x5t":"abc"}`, AlgEdDSA, []string{"kty", "crv", "x", "x5t"}},
		{"p-256", string(ec), AlgES256, []string{"kty", "crv", "x", "y"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := PublishedKey([]byte(tt.raw))
			if err != nil {
				t.Fatal(err)
			}
			var sent map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tt.raw), &sent); err != nil {
				t.Fatal(err)
			}
			for _, m := range tt.keep {
				if string(got[m]) != string(sent[m]) {
					t.Errorf("%s = %s, want %s verbatim", m, got[m], sent[m])
				}
			}
			if len(got) != len(sent)+2-countPresent(sent, "kid", "alg") {
				t.Errorf("published %d members from %d registered: %v", len(got), len(sent), got)
			}
			want, err := Thumbprint([]byte(tt.raw))
			if err != nil {
				t.Fatal(err)
			}
			if string(got["kid"]) != `"`+want+`"` {
				t.Errorf("kid = %s, want the thumbprint %q", got["kid"], want)
			}
			if string(got["alg"]) != `"`+tt.wantAlg+`"` {
				t.Errorf("alg = %s, want %q", got["alg"], tt.wantAlg)
			}
		})
	}
	for _, bad := range []string{`{`, `[]`, `{"kty":"RSA","n":"AQAB","e":"AQAB"}`, string(bytes.Replace(okp, []byte(`"use"`), []byte(`"d":"x","use"`), 1))} {
		if _, err := PublishedKey([]byte(bad)); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("PublishedKey(%s) error = %v, want ErrInvalidKey", bad, err)
		}
	}
}

func countPresent(m map[string]json.RawMessage, keys ...string) int {
	n := 0
	for _, k := range keys {
		if _, ok := m[k]; ok {
			n++
		}
	}
	return n
}
