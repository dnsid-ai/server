// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package registry

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/lestrrat-go/jwx/v3/jwk"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// ErrInvalidOperationalKey reports an operational key the registry cannot
// use: not a JWK, not a public key, of a type and curve no signature
// algorithm in crypto takes, with an alg that names another, declared
// for something other than verifying signatures, or a point no honest
// signer holds (crypto.KeyAlgorithm). The error wraps the reason.
var ErrInvalidOperationalKey = errors.New("registry: invalid operational key")

// PublicJWK is a public signing key as a key document serves it: a JWK
// that crypto.KeyAlgorithm accepted, with a kid and the alg of its
// algorithm. Only this package builds a non-zero value, so holding one
// proves the checks ran, and the JSON it carries is the key re-encoded
// from the parsed form, so what is stored and served is what was checked.
// The zero value is no key.
type PublicJWK struct {
	raw   []byte
	kid   string
	thumb string
}

// newPublicJWK checks key with crypto.KeyAlgorithm and completes it,
// giving it its RFC 7638 thumbprint as kid and its algorithm as alg where
// it lacks them, since the draft requires both of a served key. The
// thumbprint is kept for the log's state hash.
func newPublicJWK(key jwk.Key) (PublicJWK, error) {
	alg, err := dnsidcrypto.KeyAlgorithm(key)
	if err != nil {
		return PublicJWK{}, err
	}
	thumb, err := dnsidcrypto.Thumbprint(key)
	if err != nil {
		return PublicJWK{}, err
	}
	kid, ok := key.KeyID()
	if !ok || kid == "" {
		kid = thumb
		if err := key.Set(jwk.KeyIDKey, kid); err != nil {
			return PublicJWK{}, err
		}
	}
	if _, ok := key.Algorithm(); !ok {
		if err := key.Set(jwk.AlgorithmKey, alg); err != nil {
			return PublicJWK{}, err
		}
	}
	out, err := json.Marshal(key)
	if err != nil {
		return PublicJWK{}, err
	}
	return PublicJWK{raw: out, kid: kid, thumb: thumb}, nil
}

// NewPublicJWK checks pub, a public key of a type jwk.Import takes, with
// crypto.KeyAlgorithm and returns it as the JWK a key document serves,
// with its RFC 7638 thumbprint as kid and its algorithm as alg. It is how
// a signer outside this package builds its key.
func NewPublicJWK(pub crypto.PublicKey) (PublicJWK, error) {
	key, err := jwk.Import(pub)
	if err != nil {
		return PublicJWK{}, err
	}
	return newPublicJWK(key)
}

// Thumbprint is the key's RFC 7638 thumbprint, base64url without
// padding, or "" for the zero value.
func (k PublicJWK) Thumbprint() string { return k.thumb }

// IsZero reports whether k is the zero value: no key.
func (k PublicJWK) IsZero() bool { return k.raw == nil }

// Verify checks sig over payload against k with crypto.Verify, in the
// encoding of k's algorithm. The zero value verifies nothing.
func (k PublicJWK) Verify(payload, sig []byte) error {
	if k.IsZero() {
		return errors.New("registry: no key to verify with")
	}
	key, err := k.parsed()
	if err != nil {
		return err
	}
	return dnsidcrypto.Verify(key, payload, sig)
}

// KID returns the key's kid, which is "" only for the zero value.
func (k PublicJWK) KID() string { return k.kid }

// Equal reports whether k and other are the same key with the same JWK.
func (k PublicJWK) Equal(other PublicJWK) bool { return bytes.Equal(k.raw, other.raw) }

// MarshalJSON returns the JWK as checked and completed, or null for the
// zero value.
func (k PublicJWK) MarshalJSON() ([]byte, error) {
	if k.IsZero() {
		return []byte("null"), nil
	}
	return bytes.Clone(k.raw), nil
}

// parsed parses the key again, for a caller that hands it on and may
// change it.
func (k PublicJWK) parsed() (jwk.Key, error) { return jwk.ParseKey(k.raw) }

// OperationalKey is an agent's operational public key: a PublicJWK that
// ParseOperationalKey or UnmarshalJSON accepted from what the agent
// sent, completed with a kid and an alg when the agent sent none. The
// operational key document, the record and the log entries then all
// name the same kid. The zero value is no key.
type OperationalKey struct {
	PublicJWK
}

// ParseOperationalKey checks raw, a JWK as the agent sent it, and returns
// the key. It returns ErrInvalidOperationalKey when raw is not a public
// JWK that crypto.KeyAlgorithm accepts, or declares a use other than
// signing. A key without a kid is given its RFC 7638 thumbprint and one
// without an alg is given its algorithm's, since the draft requires both
// of a served key.
func ParseOperationalKey(raw json.RawMessage) (OperationalKey, error) {
	if len(raw) == 0 {
		return OperationalKey{}, fmt.Errorf("%w: no key", ErrInvalidOperationalKey)
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return OperationalKey{}, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	if private, err := jwk.IsPrivateKey(key); err == nil && private {
		return OperationalKey{}, fmt.Errorf("%w: the key is private; send the public half", ErrInvalidOperationalKey)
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
	public, err := newPublicJWK(key)
	if err != nil {
		return OperationalKey{}, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	return OperationalKey{public}, nil
}

// Equal reports whether k and other are the same key with the same JWK.
func (k OperationalKey) Equal(other OperationalKey) bool { return k.PublicJWK.Equal(other.PublicJWK) }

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
