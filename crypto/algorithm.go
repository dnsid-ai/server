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

package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// ErrUnsupportedKey is what KeyAlgorithm and Verify wrap for a key no
// entry of the algorithm table takes, or whose alg names another.
var ErrUnsupportedKey = errors.New("unsupported signing key")

// ErrInvalidSignature is what Verify wraps for a signature that does not
// verify, including one in another encoding than the algorithm's.
var ErrInvalidSignature = errors.New("invalid signature")

// algorithm is one entry of the table: the JOSE alg, the key type and
// curve it takes, the check on a public key of that type beyond what jwx
// does when it parses one, and the verification of a signature in the
// algorithm's JOSE encoding.
type algorithm struct {
	alg    jwa.SignatureAlgorithm
	kty    jwa.KeyType
	crv    jwa.EllipticCurveAlgorithm
	check  func(jwk.Key) error
	verify func(key jwk.Key, payload, sig []byte) error
}

// algorithms is every signature algorithm a key may declare. Adding an
// entry is all the server needs to take another.
var algorithms = []algorithm{
	{alg: jwa.EdDSA(), kty: jwa.OKP(), crv: jwa.Ed25519(), check: checkEd25519, verify: verifyEd25519},
	{alg: jwa.ES256(), kty: jwa.EC(), crv: jwa.P256(), check: checkP256, verify: verifyES256},
}

// lookup finds the entry for key's kty and crv, and refuses a private key
// and an alg member that names another algorithm.
func lookup(key jwk.Key) (algorithm, error) {
	if key == nil {
		return algorithm{}, fmt.Errorf("%w: no key", ErrUnsupportedKey)
	}
	if private, err := jwk.IsPrivateKey(key); err != nil || private {
		return algorithm{}, fmt.Errorf("%w: the key is private", ErrUnsupportedKey)
	}
	crv, _ := curve(key)
	for _, a := range algorithms {
		if key.KeyType() != a.kty || crv != a.crv {
			continue
		}
		if alg, ok := key.Algorithm(); ok && alg.String() != a.alg.String() {
			return algorithm{}, fmt.Errorf("%w: alg %s for a %s %s key, want %s", ErrUnsupportedKey, alg, a.kty, a.crv, a.alg)
		}
		return a, nil
	}
	return algorithm{}, fmt.Errorf("%w: key type %s, curve %s", ErrUnsupportedKey, key.KeyType(), crv)
}

// KeyAlgorithm returns the signature algorithm of key, a public JWK, from
// its kty and crv, after checking the key. It returns ErrUnsupportedKey
// for a private key, a type and curve the table has no entry for, or an
// alg member that names another algorithm, and ErrInvalidPoint for a
// point no honest signer holds.
func KeyAlgorithm(key jwk.Key) (jwa.SignatureAlgorithm, error) {
	a, err := lookup(key)
	if err != nil {
		return jwa.EmptySignatureAlgorithm(), err
	}
	if err := a.check(key); err != nil {
		return jwa.EmptySignatureAlgorithm(), err
	}
	return a.alg, nil
}

// Verify checks sig, in the JOSE encoding of key's algorithm, over payload
// against key. It returns ErrUnsupportedKey as KeyAlgorithm does and
// ErrInvalidSignature for a signature that does not verify. When
// CheckEd25519Point refuses an Ed25519 key or R, the error also wraps
// ErrInvalidPoint.
func Verify(key jwk.Key, payload, sig []byte) error {
	a, err := lookup(key)
	if err != nil {
		return err
	}
	return a.verify(key, payload, sig)
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint of key, base64url without
// padding: the hash of its type's required members.
func Thumbprint(key jwk.Key) (string, error) {
	if key == nil {
		return "", errors.New("no key to thumbprint")
	}
	sum, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

// curve is key's crv member, for the key types that have one.
func curve(key jwk.Key) (jwa.EllipticCurveAlgorithm, bool) {
	type curved interface {
		Crv() (jwa.EllipticCurveAlgorithm, bool)
	}
	if k, ok := key.(curved); ok {
		return k.Crv()
	}
	return jwa.EmptyEllipticCurveAlgorithm(), false
}

func ed25519Public(key jwk.Key) (ed25519.PublicKey, error) {
	var pub ed25519.PublicKey
	if err := jwk.Export(key, &pub); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedKey, err)
	}
	return pub, nil
}

func checkEd25519(key jwk.Key) error {
	pub, err := ed25519Public(key)
	if err != nil {
		return err
	}
	return CheckEd25519Point(pub)
}

func verifyEd25519(key jwk.Key, payload, sig []byte) error {
	pub, err := ed25519Public(key)
	if err != nil {
		return err
	}
	if err := CheckEd25519Point(pub); err != nil {
		return fmt.Errorf("%w: Ed25519 key: %w", ErrInvalidSignature, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: Ed25519 signature of %d bytes, want %d", ErrInvalidSignature, len(sig), ed25519.SignatureSize)
	}
	if err := CheckEd25519Point(sig[:PointSize]); err != nil {
		return fmt.Errorf("%w: Ed25519 R: %w", ErrInvalidSignature, err)
	}
	if !ed25519.Verify(pub, payload, sig) {
		return fmt.Errorf("%w: Ed25519", ErrInvalidSignature)
	}
	return nil
}

func p256Public(key jwk.Key) (*ecdsa.PublicKey, error) {
	var pub ecdsa.PublicKey
	if err := jwk.Export(key, &pub); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedKey, err)
	}
	return &pub, nil
}

// checkP256 refuses a point off the curve, which jwx already refuses when
// it parses a key. P-256 has cofactor 1, so there is no small-order point.
func checkP256(key jwk.Key) error {
	pub, err := p256Public(key)
	if err != nil {
		return err
	}
	if pub.Curve != elliptic.P256() {
		return fmt.Errorf("%w: not a P-256 key", ErrInvalidPoint)
	}
	encoded, err := pub.Bytes()
	if err == nil {
		_, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), encoded)
	}
	if err != nil {
		return fmt.Errorf("%w: not a P-256 point", ErrInvalidPoint)
	}
	return nil
}

// es256Size is the length of an ES256 signature in its JOSE encoding, the
// 32-byte r then the 32-byte s (RFC 7518 section 3.4).
const es256Size = 64

// verifyES256 accepts a high s as dnsid-go and C2SP do, and refuses an
// ASN.1 DER signature by its length.
func verifyES256(key jwk.Key, payload, sig []byte) error {
	pub, err := p256Public(key)
	if err != nil {
		return err
	}
	if len(sig) != es256Size {
		return fmt.Errorf("%w: ES256 signature of %d bytes, want %d", ErrInvalidSignature, len(sig), es256Size)
	}
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256(payload)
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return fmt.Errorf("%w: ES256", ErrInvalidSignature)
	}
	return nil
}
