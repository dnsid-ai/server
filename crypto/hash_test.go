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
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/dnsid-ai/server/crypto"
	"github.com/dnsid-ai/server/testkeys"
)

// TestThumbprint: RFC 8037 appendix A.3's thumbprint of its example key, and
// the c2sp-tlog log method's Section 20 thumbprints of its vector keys.
func TestThumbprint(t *testing.T) {
	for name, want := range map[string]string{
		"rfc8037-public":          "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
		"logmethod-entity":        "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4",
		"logmethod-operational-1": "aVBtapLd11SUVKIMGJfPzOEDuN0sXcmzJQNVT-_sKEU",
		"logmethod-operational-2": "d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY",
	} {
		assert.Equal(t, want, crypto.Thumbprint(testkeys.Public(t, name)), name)
	}
}

// TestStateHash: the log method's Section 20 vectors, the prev_state_hash
// of the KEY_ROTATION and of the REVOCATION.
func TestStateHash(t *testing.T) {
	entity := crypto.Thumbprint(testkeys.Public(t, "logmethod-entity"))
	op1 := crypto.Thumbprint(testkeys.Public(t, "logmethod-operational-1"))
	op2 := crypto.Thumbprint(testkeys.Public(t, "logmethod-operational-2"))
	assert.Equal(t, "YRFvPab3vZRuRdzCYwliPbQ4HmcnXMf9yqSnTUXGM9Q", crypto.StateHash("agent.example", "ACTIVE", entity, op1), "after the ISSUANCE")
	assert.Equal(t, "ookppISqCyyMne2rBNZ5doa2ULLu1zBG74iGCx7UAC8", crypto.StateHash("agent.example", "ACTIVE", entity, op2), "after the KEY_ROTATION")
}

// TestEntryHash: FIPS 180-4's SHA-256 of the empty string, in lowercase hex.
func TestEntryHash(t *testing.T) {
	assert.Equal(t, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", crypto.EntryHash(nil))
}
