package registry

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// ErrInvalidKey is matched by every refusal of an operational key: not a
// JWK, not a public key, or not one of the key types the DNSid profile
// allows.
var ErrInvalidKey = errors.New("invalid operational key")

// ErrSignatureInvalid is returned when a signature does not verify under
// the agent's operational key.
var ErrSignatureInvalid = errors.New("signature invalid")

// publicJWK is the part of a JWK this server reads. The profile allows two
// key types, Ed25519 (EdDSA) and P-256 (ES256), which the standard
// library verifies; nothing else of the JWK is interpreted here.
type publicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	D   string `json:"d"`
}

// parsePublicKey decodes a public JWK into the key the standard library
// verifies with. It refuses a JWK carrying a private component, so an
// agent that sends its private key by mistake is turned away rather than
// published.
func parsePublicKey(raw []byte) (crypto.PublicKey, error) {
	var k publicJWK
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("registry: %w: not a JWK: %w", ErrInvalidKey, err)
	}
	if k.D != "" {
		return nil, fmt.Errorf("registry: %w: JWK carries a private component", ErrInvalidKey)
	}
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519":
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("registry: %w: Ed25519 x is not %d base64url bytes", ErrInvalidKey, ed25519.PublicKeySize)
		}
		return ed25519.PublicKey(x), nil
	case k.Kty == "EC" && k.Crv == "P-256":
		x, errX := base64.RawURLEncoding.DecodeString(k.X)
		y, errY := base64.RawURLEncoding.DecodeString(k.Y)
		if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
			return nil, fmt.Errorf("registry: %w: P-256 x and y are not 32 base64url bytes each", ErrInvalidKey)
		}
		// The uncompressed SEC 1 form is 0x04 followed by x and y; parsing it
		// is also the on-curve check.
		point := append([]byte{4}, append(x, y...)...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if err != nil {
			return nil, fmt.Errorf("registry: %w: P-256 point: %w", ErrInvalidKey, err)
		}
		return pub, nil
	default:
		return nil, fmt.Errorf("registry: %w: kty %q crv %q is not Ed25519 or P-256", ErrInvalidKey, k.Kty, k.Crv)
	}
}

// verifySignature checks sig over message under the public JWK. An ES256
// signature is the JWS form, R and S concatenated, which is what dnsid-go
// produces; an Ed25519 signature is the standard 64 bytes.
func verifySignature(jwk, message, sig []byte) error {
	pub, err := parsePublicKey(jwk)
	if err != nil {
		return err
	}
	switch pub := pub.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, message, sig) {
			return fmt.Errorf("registry: %w", ErrSignatureInvalid)
		}
	case *ecdsa.PublicKey:
		if len(sig) != 64 {
			return fmt.Errorf("registry: %w: an ES256 signature is 64 bytes, got %d", ErrSignatureInvalid, len(sig))
		}
		digest := sha256.Sum256(message)
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return fmt.Errorf("registry: %w", ErrSignatureInvalid)
		}
	}
	return nil
}
