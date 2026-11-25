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

// Package crypto holds the protocol's hashes, the check of a log entry's
// signatures, and the check on a curve point that the standard library
// leaves to its caller. The server and the conformance runner share it, so
// it imports nothing else of ours; it isolates filippo.io/edwards25519.
package crypto

import (
	"bytes"
	"errors"
	"fmt"

	"filippo.io/edwards25519"
)

// PointSize is the length of an encoded edwards25519 point: an Ed25519
// public key, or the R half of a signature.
const PointSize = 32

// ErrInvalidPoint is what CheckEd25519Point wraps for every refusal.
var ErrInvalidPoint = errors.New("invalid edwards25519 point")

// CheckEd25519Point returns nil when b is the canonical encoding of a point on
// edwards25519 that is not of small order, which is what an Ed25519 public
// key and the R of a signature must be.
//
// crypto/ed25519 checks neither. For a small-order key, a signature made
// of a small-order R and S = 0 verifies over any message with no private
// key: an agent registered with the identity point could countersign its
// ISSUANCE entry without holding anything. For a non-canonical encoding, two
// byte strings name one key, so a key stored and served by its bytes
// would not be the key a verifier decodes. libsodium refuses both before
// every verification; this is the same check, by multiplying the decoded
// point by the cofactor rather than comparing against a table.
func CheckEd25519Point(b []byte) error {
	if len(b) != PointSize {
		return fmt.Errorf("%w: %d bytes, want %d", ErrInvalidPoint, len(b), PointSize)
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		return fmt.Errorf("%w: not on the curve", ErrInvalidPoint)
	}
	if !bytes.Equal(p.Bytes(), b) {
		return fmt.Errorf("%w: non-canonical encoding", ErrInvalidPoint)
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return fmt.Errorf("%w: small order", ErrInvalidPoint)
	}
	return nil
}
