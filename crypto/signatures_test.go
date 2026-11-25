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

package crypto_test

import (
	"strings"
	"testing"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/crypto"
	"github.com/dnsid-ai/server/testkeys"
)

// The c2sp-tlog log method's Section 20 KEY_ROTATION vector, signed by the
// logmethod-operational-1 and logmethod-operational-2 test keys.
const vectorKeyRotation = `{"fqdn":"agent.example","kind":"dnsid.lifecycle","log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","new_ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-test-2","kty":"OKP","x":"ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw"},"new_thumb":"d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY","prev_event_id":"BcEvdCSvAUW3r4YER1-rXMGWMACv6--RGhn-CzPAnjE","prev_state_hash":"YRFvPab3vZRuRdzCYwliPbQ4HmcnXMf9yqSnTUXGM9Q","prev_thumb":"aVBtapLd11SUVKIMGJfPzOEDuN0sXcmzJQNVT-_sKEU","seq":1,"sigs":{"new_op":{"kid":"op-test-2","sig":"hVzw7v7XpXbamQXFlzUQLvdUKISF-VanLoG7BJtw5BwPKMkezJ5UCiCh7lZHDFcLxzhdS_i6JXANobygihsTBg"},"prev_op":{"kid":"op-test-1","sig":"uGD9nJDBclDHeVYWuXl7BMQNbwYXYxFJQzOLwh6tziQ-2_7rJKRNiF4gh1ORG_TDdFOT_UvtacXU5M86XGq8Dw"}},"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782259200,"type":"KEY_ROTATION","v":1}`

// TestVerifySignatures: the vector verifies under its own keys, and is
// refused with a role's key swapped, a signature missing or a kid changed.
func TestVerifySignatures(t *testing.T) {
	key := func(name string) jwk.Key {
		k, err := jwk.ParseKey(testkeys.JWK(t, name))
		require.NoError(t, err)
		return k
	}
	verify := func(entry string, prev, next jwk.Key) error {
		client, err := c2sptlog.New("c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw")
		require.NoError(t, err)
		prepared, err := client.ParsePreparedEvent([]byte(entry))
		require.NoError(t, err)
		return crypto.VerifySignatures(prepared, []byte(entry), map[c2sptlog.SignerRole]jwk.Key{
			c2sptlog.SignerPreviousOperational: prev,
			c2sptlog.SignerNewOperational:      next,
		})
	}
	op1, op2 := key("logmethod-operational-1"), key("logmethod-operational-2")
	require.NoError(t, verify(vectorKeyRotation, op1, op2))

	assert.Error(t, verify(vectorKeyRotation, op2, op2), "prev_op checked against another key")
	assert.Error(t, verify(vectorKeyRotation, op1, nil), "no key for new_op")
	withoutNewOp := strings.Replace(vectorKeyRotation, `"new_op":{"kid":"op-test-2","sig":"hVzw7v7XpXbamQXFlzUQLvdUKISF-VanLoG7BJtw5BwPKMkezJ5UCiCh7lZHDFcLxzhdS_i6JXANobygihsTBg"},`, "", 1)
	assert.Error(t, verify(withoutNewOp, op1, op2), "new_op missing")
	otherKid := strings.Replace(vectorKeyRotation, `"prev_op":{"kid":"op-test-1"`, `"prev_op":{"kid":"op-test-9"`, 1)
	assert.Error(t, verify(otherKid, op1, op2), "prev_op naming another kid")
}
