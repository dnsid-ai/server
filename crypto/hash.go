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
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

// Thumbprint is the RFC 7638 SHA-256 thumbprint of an Ed25519 public key,
// base64url without padding: the hash of its required members, crv, kty
// and x, in that order (RFC 8037 appendix A.3).
func Thumbprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(pub) + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// StateHash is the c2sp-tlog log method's hash of a lifecycle state:
// base64url-no-pad(SHA-256("dnsid-c2sp-state-v1" || JCS(state))), the
// state being exactly these four members, all strings.
func StateHash(fqdn, status, entityThumb, operationalThumb string) string {
	// The members in JCS order, encoded without HTML escaping as JCS does.
	state := struct {
		EntityThumb      string `json:"entity_thumb"`
		FQDN             string `json:"fqdn"`
		OperationalThumb string `json:"operational_thumb"`
		Status           string `json:"status"`
	}{entityThumb, fqdn, operationalThumb, status}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(state) // four strings always encode
	digest := sha256.New()
	digest.Write([]byte("dnsid-c2sp-state-v1"))
	digest.Write(bytes.TrimSuffix(canonical.Bytes(), []byte("\n")))
	return base64.RawURLEncoding.EncodeToString(digest.Sum(nil))
}

// EntryHash is a submitted entry's entry_hash: the lowercase hex SHA-256
// of its exact bytes.
func EntryHash(entry []byte) string {
	sum := sha256.Sum256(entry)
	return hex.EncodeToString(sum[:])
}
