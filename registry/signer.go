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

// EntitySigner holds the entity key: the key that signs every record this
// registry publishes and whose public half is served as the entity key
// document. It is defined here because the registry is its consumer; the
// plugins under components/signer implement it.
type EntitySigner interface {
	// PublicJWK returns the public key as the entity key document serves
	// it. Its kid is what a verifier matches the record's signature to.
	PublicJWK() PublicJWK
	// Sign returns the bare Ed25519 signature over message.
	Sign(message []byte) ([]byte, error)
}
