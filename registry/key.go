package registry

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/server/crypto"
)

// ErrInvalidOperationalKey reports an operational key the registry cannot
// use: not a JWK, not a public key, not Ed25519, declared for something
// other than verifying signatures, or a point no honest signer holds
// (crypto.CheckEd25519Point). The error wraps the reason.
var ErrInvalidOperationalKey = errors.New("registry: invalid operational key")

// OperationalKey is an agent's operational public key as a checked JWK.
// Only ParseOperationalKey and UnmarshalJSON build a non-zero value, so
// holding one proves the checks ran: it is a public Ed25519 key, its
// point passed crypto.CheckEd25519Point, and the JSON it carries is the key
// re-encoded from the parsed form, so what is stored and served is
// exactly what was accepted. The zero value is no key.
type OperationalKey struct {
	raw []byte
	pub ed25519.PublicKey
	kid string
}

// ParseOperationalKey checks raw, a JWK as the agent sent it, and returns
// the key. It returns ErrInvalidOperationalKey when raw is not a public
// Ed25519 JWK with a usable point, or declares a use other than signing.
func ParseOperationalKey(raw json.RawMessage) (OperationalKey, error) {
	if len(raw) == 0 {
		return OperationalKey{}, fmt.Errorf("%w: no key", ErrInvalidOperationalKey)
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return OperationalKey{}, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	if _, private := key.(jwk.OKPPrivateKey); private {
		return OperationalKey{}, fmt.Errorf("%w: the key is private; send the public half", ErrInvalidOperationalKey)
	}
	okp, ok := key.(jwk.OKPPublicKey)
	if !ok || key.KeyType() != jwa.OKP() {
		return OperationalKey{}, fmt.Errorf("%w: key type %s is not OKP", ErrInvalidOperationalKey, key.KeyType())
	}
	if crv, ok := okp.Crv(); !ok || crv != jwa.Ed25519() {
		return OperationalKey{}, fmt.Errorf("%w: curve %s is not Ed25519", ErrInvalidOperationalKey, crv)
	}
	if alg, ok := key.Algorithm(); ok && alg.String() != jwa.EdDSA().String() {
		return OperationalKey{}, fmt.Errorf("%w: alg %s is not EdDSA", ErrInvalidOperationalKey, alg)
	}
	// use and key_ops are optional (RFC 7517), but a key that says it is
	// for something other than verifying signatures is not an operational
	// key. A key_ops list that also names other operations is accepted.
	if use, ok := key.KeyUsage(); ok && use != string(jwk.ForSignature) {
		return OperationalKey{}, fmt.Errorf("%w: use %q is not %q", ErrInvalidOperationalKey, use, jwk.ForSignature)
	}
	if ops, ok := key.KeyOps(); ok && !slices.Contains(ops, jwk.KeyOpVerify) {
		return OperationalKey{}, fmt.Errorf("%w: key_ops %v does not include %q", ErrInvalidOperationalKey, ops, jwk.KeyOpVerify)
	}
	var pub ed25519.PublicKey
	if err := jwk.Export(key, &pub); err != nil {
		return OperationalKey{}, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return OperationalKey{}, fmt.Errorf("%w: %d-byte key", ErrInvalidOperationalKey, len(pub))
	}
	if err := crypto.CheckEd25519Point(pub); err != nil {
		return OperationalKey{}, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	out, err := json.Marshal(key)
	if err != nil {
		return OperationalKey{}, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	kid, _ := key.KeyID()
	return OperationalKey{raw: out, pub: pub, kid: kid}, nil
}

// IsZero reports whether k is the zero value, an agent with no key.
func (k OperationalKey) IsZero() bool { return k.raw == nil }

// Public returns the Ed25519 public key, nil for the zero value. It is
// what the agent's signatures are verified against.
func (k OperationalKey) Public() ed25519.PublicKey { return k.pub }

// KID returns the key's kid, or "" when the agent sent none.
func (k OperationalKey) KID() string { return k.kid }

// Equal reports whether k and other are the same key with the same JWK.
func (k OperationalKey) Equal(other OperationalKey) bool { return bytes.Equal(k.raw, other.raw) }

// MarshalJSON returns the JWK as accepted, or null for the zero value.
func (k OperationalKey) MarshalJSON() ([]byte, error) {
	if k.IsZero() {
		return []byte("null"), nil
	}
	return bytes.Clone(k.raw), nil
}

// UnmarshalJSON parses b the way ParseOperationalKey does, so a key read
// back from a store is checked again before it is used. null is the zero
// value.
func (k *OperationalKey) UnmarshalJSON(b []byte) error {
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		*k = OperationalKey{}
		return nil
	}
	parsed, err := ParseOperationalKey(b)
	if err != nil {
		return err
	}
	*k = parsed
	return nil
}
