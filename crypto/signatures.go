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
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// Copied from dnsid-go v0.40.0 log/c2sptlog (verifyPresentSignatures,
// verifyEventSignature, parseSig), which checks a KEY_ROTATION only against
// the stream's history; Ed25519 alone is kept, the one operational key
// this server takes.

// VerifySignatures checks each signature the entry's type requires against
// the key keys holds for its role. Unlike dnsid-go's copy, a missing
// signature is an error.
func VerifySignatures(prepared *c2sptlog.PreparedEvent, entry []byte, keys map[c2sptlog.SignerRole]jwk.Key) error {
	var envelope struct {
		Sigs map[string]any `json:"sigs"`
	}
	if err := json.Unmarshal(entry, &envelope); err != nil {
		return fmt.Errorf("dnsid: c2sp-tlog event is not JSON: %w", err)
	}
	for _, role := range prepared.RequiredSignatures() {
		raw, ok := envelope.Sigs[signatureName(role)]
		if !ok {
			return fmt.Errorf("dnsid: missing c2sp-tlog signature for role %q", role)
		}
		value, ok := parseSig(raw)
		if !ok || value.Kid == "" || value.Sig == "" {
			return fmt.Errorf("dnsid: malformed c2sp-tlog signature for role %q", role)
		}
		key := keys[role]
		if key == nil {
			return fmt.Errorf("dnsid: no verified key is available for signer role %q", role)
		}
		kid, ok := key.KeyID()
		if !ok || kid == "" || kid != value.Kid {
			return fmt.Errorf("dnsid: c2sp-tlog signature kid does not match signer role %q key", role)
		}
		if err := verifyEventSignature(key, prepared.SignedBytes(), value.Sig); err != nil {
			return fmt.Errorf("dnsid: invalid c2sp-tlog signature for role %q: %w", role, err)
		}
	}
	return nil
}

func signatureName(role c2sptlog.SignerRole) string {
	switch role {
	case c2sptlog.SignerEntity:
		return "ae"
	case c2sptlog.SignerOperationalCountersignature:
		return "op"
	case c2sptlog.SignerPreviousOperational:
		return "prev_op"
	case c2sptlog.SignerNewOperational:
		return "new_op"
	default:
		return ""
	}
}

func verifyEventSignature(key jwk.Key, payload []byte, sigValue string) error {
	if key == nil {
		return errors.New("dnsid: missing c2sp-tlog signature key")
	}
	if sigValue == "" {
		return errors.New("dnsid: missing c2sp-tlog signature")
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigValue)
	if err != nil {
		return fmt.Errorf("dnsid: invalid c2sp-tlog signature encoding: %w", err)
	}
	okp, ok := key.(jwk.OKPPublicKey)
	if !ok || key.KeyType() != jwa.OKP() {
		return errors.New("dnsid: unsupported c2sp-tlog signature key type")
	}
	if crv, ok := okp.Crv(); !ok || crv != jwa.Ed25519() {
		return errors.New("dnsid: unsupported OKP c2sp-tlog signature key")
	}
	var pub ed25519.PublicKey
	if err := jwk.Export(key, &pub); err != nil {
		return fmt.Errorf("dnsid: exporting Ed25519 key: %w", err)
	}
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("dnsid: invalid Ed25519 c2sp-tlog signature")
	}
	return nil
}

type signatureValue struct {
	Kid string `json:"kid"`
	Sig string `json:"sig"`
}

func parseSig(v any) (signatureValue, bool) {
	obj, ok := v.(map[string]any)
	if !ok {
		return signatureValue{}, false
	}
	kid, kidOK := obj["kid"].(string)
	sig, sigOK := obj["sig"].(string)
	return signatureValue{Kid: kid, Sig: sig}, kidOK && sigOK
}
