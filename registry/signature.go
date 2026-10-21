package registry

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/dnsid-ai/server/crypto"
)

// ErrInvalidSignature reports a signature the registry will not accept:
// not base64url text, not the size of an Ed25519 signature, an R half
// that is no usable curve point (crypto.CheckEd25519Point), or one that
// does not verify over the nonce with the agent's operational key. The
// error wraps the reason.
var ErrInvalidSignature = errors.New("registry: invalid signature")

// Signature is an Ed25519 signature as the challenge route takes it,
// decoded and checked. Only ParseSignature builds a non-zero value, so
// holding one proves the checks of its shape ran; whether the agent's
// key made it is Verify's question. The zero value is no signature.
type Signature struct {
	raw []byte
}

// ParseSignature decodes text, the base64url signature as the agent sent
// it, and returns the signature. Padding is tolerated: the contract says
// base64url and the SDK sends it unpadded. It returns
// ErrInvalidSignature when text is not base64url, not
// ed25519.SignatureSize bytes once decoded, or has an R half that is no
// usable point, the check the operational key got at registration,
// since crypto/ed25519 makes neither.
func ParseSignature(text string) (Signature, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(text, "="))
	if err != nil {
		return Signature{}, fmt.Errorf("%w: not base64url: %w", ErrInvalidSignature, err)
	}
	if len(raw) != ed25519.SignatureSize {
		return Signature{}, fmt.Errorf("%w: %d bytes, want %d", ErrInvalidSignature, len(raw), ed25519.SignatureSize)
	}
	if err := crypto.CheckEd25519Point(raw[:crypto.PointSize]); err != nil {
		return Signature{}, fmt.Errorf("%w: R: %w", ErrInvalidSignature, err)
	}
	return Signature{raw: raw}, nil
}

// IsZero reports whether s is the zero value, no signature.
func (s Signature) IsZero() bool { return s.raw == nil }

// Verify reports whether s is key's signature over message. It is false
// for the zero signature and for the zero key.
func (s Signature) Verify(key OperationalKey, message []byte) bool {
	if s.IsZero() || key.IsZero() {
		return false
	}
	return ed25519.Verify(key.Public(), message, s.raw)
}

// String returns the signature as the route takes it, unpadded base64url,
// or "" for the zero value.
func (s Signature) String() string {
	if s.IsZero() {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(s.raw)
}
