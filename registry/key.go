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

// The JWS algorithms of the two key types, as the alg member of a
// published JWK names them.
const (
	AlgEdDSA = "EdDSA"
	AlgES256 = "ES256"
)

// parsePublicKey decodes a public JWK into the key the standard library
// verifies with. It refuses a JWK carrying a private component, so an
// agent that sends its private key by mistake is turned away rather than
// published.
func parsePublicKey(raw []byte) (crypto.PublicKey, error) {
	_, pub, err := parseJWK(raw)
	return pub, err
}

// parseJWK is parsePublicKey keeping the members it read, for the
// thumbprint and the algorithm.
func parseJWK(raw []byte) (publicJWK, crypto.PublicKey, error) {
	var k publicJWK
	if err := json.Unmarshal(raw, &k); err != nil {
		return k, nil, fmt.Errorf("registry: %w: not a JWK: %w", ErrInvalidKey, err)
	}
	if k.D != "" {
		return k, nil, fmt.Errorf("registry: %w: JWK carries a private component", ErrInvalidKey)
	}
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519":
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return k, nil, fmt.Errorf("registry: %w: Ed25519 x is not %d base64url bytes", ErrInvalidKey, ed25519.PublicKeySize)
		}
		return k, ed25519.PublicKey(x), nil
	case k.Kty == "EC" && k.Crv == "P-256":
		x, errX := base64.RawURLEncoding.DecodeString(k.X)
		y, errY := base64.RawURLEncoding.DecodeString(k.Y)
		if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
			return k, nil, fmt.Errorf("registry: %w: P-256 x and y are not 32 base64url bytes each", ErrInvalidKey)
		}
		// The uncompressed SEC 1 form is 0x04 followed by x and y; parsing it
		// is also the on-curve check.
		point := append([]byte{4}, append(x, y...)...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if err != nil {
			return k, nil, fmt.Errorf("registry: %w: P-256 point: %w", ErrInvalidKey, err)
		}
		return k, pub, nil
	default:
		return k, nil, fmt.Errorf("registry: %w: kty %q crv %q is not Ed25519 or P-256", ErrInvalidKey, k.Kty, k.Crv)
	}
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of the public JWK as
// unpadded base64url: the hash of its required members in lexicographic
// order with no whitespace. It is the kid of every key this registry
// publishes, and the kid dnsid-go gives the keys it generates, so the two
// agree for an SDK agent. A key that Register refuses matches
// ErrInvalidKey.
func Thumbprint(raw []byte) (string, error) {
	k, _, err := parseJWK(raw)
	if err != nil {
		return "", err
	}
	return k.thumbprint(), nil
}

// thumbprint is the RFC 7638 computation over a key parseJWK accepted. The
// members are marshalled from a struct so their order is fixed and their
// values are the base64url strings as the agent sent them.
func (k publicJWK) thumbprint() string {
	var input []byte
	switch k.Kty {
	case "OKP":
		input, _ = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
		}{k.Crv, k.Kty, k.X})
	default:
		input, _ = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}{k.Crv, k.Kty, k.X, k.Y})
	}
	sum := sha256.Sum256(input)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// algorithm is the JWS algorithm of a key parseJWK accepted.
func (k publicJWK) algorithm() string {
	if k.Kty == "OKP" {
		return AlgEdDSA
	}
	return AlgES256
}

// PublishedKey returns an operational key as the agent's JWKS serves it.
// Every member of the JWK the agent registered is kept verbatim. The kid
// is set to the key's RFC 7638 thumbprint and the alg to the JWS algorithm
// of its type, the two members the draft-01 profile requires of every
// published key. A registered kid or alg that says otherwise is replaced;
// dnsid-go sends exactly these, so for an SDK agent nothing changes. A key
// that Register refuses matches ErrInvalidKey.
func PublishedKey(raw []byte) (map[string]json.RawMessage, error) {
	k, _, err := parseJWK(raw)
	if err != nil {
		return nil, err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, fmt.Errorf("registry: %w: not a JWK object: %w", ErrInvalidKey, err)
	}
	kid, _ := json.Marshal(k.thumbprint())
	alg, _ := json.Marshal(k.algorithm())
	members["kid"] = kid
	members["alg"] = alg
	return members, nil
}

// KeyAlgorithm returns the JWS algorithm of an operational key, AlgEdDSA
// or AlgES256 by its type: the alg the agent's JWKS publishes and the one
// a JWT signed with the key must name. A key that Register refuses
// matches ErrInvalidKey.
func KeyAlgorithm(raw []byte) (string, error) {
	k, _, err := parseJWK(raw)
	if err != nil {
		return "", err
	}
	return k.algorithm(), nil
}

// VerifySignature checks sig over message under the public JWK, which is
// how the challenge answer and an OIDC assertion are checked. An ES256
// signature is the JWS form, R and S concatenated, which is what dnsid-go
// produces; an Ed25519 signature is the standard 64 bytes. A signature
// that does not verify matches ErrSignatureInvalid; a key that Register
// refuses matches ErrInvalidKey.
func VerifySignature(jwk, message, sig []byte) error {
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
