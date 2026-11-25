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
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
	"github.com/dnsid-ai/server/testkeys"
)

// signedIssuance is the agent's ISSUANCE as prepareIssuance builds it,
// timestamped at, signed by signer as the entity and countersigned with
// rfc8037-private, the key transitionRegistry registers: an entry built
// somewhere other than the registry.
func signedIssuance(t *testing.T, r *Registry, signer EntitySigner, agent *Agent, at time.Time) []byte {
	t.Helper()
	ctx := context.Background()
	client, err := c2sptlog.New(r.streamReference(agent).String())
	require.NoError(t, err)
	operational, err := jwk.ParseKey(agent.OperationalKey.raw)
	require.NoError(t, err)
	entity, err := newEntityKeyProvider(signer)
	require.NoError(t, err)
	prepared, err := client.PrepareEvent(dnsidlog.LogEvent{
		Type:                        dnsidlog.LogEventIssuance,
		Domain:                      agent.FQDN,
		Timestamp:                   at,
		GovernanceID:                r.entity,
		InitialOperationalPublicKey: operational,
		InitialEntityPublicKey:      entity.key,
	})
	require.NoError(t, err)
	prepared, err = client.SignPreparedEvent(ctx, prepared, c2sptlog.SignerEntity, entity)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "operational.json")
	require.NoError(t, os.WriteFile(path, testkeys.JWK(t, "rfc8037-private"), 0o600))
	kp, err := dnsid.NewLocalKeyProvider(path)
	require.NoError(t, err)
	prepared, err = client.SignPreparedEvent(ctx, prepared, c2sptlog.SignerOperationalCountersignature, kp)
	require.NoError(t, err)
	entry, err := client.PreparedEntryBytes(ctx, prepared)
	require.NoError(t, err)
	return entry
}

// withMember is entry with one member set to value, the signatures left
// as they were.
func withMember(t *testing.T, entry []byte, member string, value any) []byte {
	t.Helper()
	var envelope map[string]any
	require.NoError(t, json.Unmarshal(entry, &envelope))
	envelope[member] = value
	changed, err := json.Marshal(envelope)
	require.NoError(t, err)
	return changed
}

// TestCheckCountersigned: an entry is checked by itself, not against the
// registration's bytes. One with a new timestamp signed by the entity is
// taken; one timestamped after the registry's clock, or naming another
// agent, entity, entity key or operational key, is refused before its
// signatures are checked.
func TestCheckCountersigned(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	ctx := context.Background()
	r, _, store := transitionRegistry(t)
	agent := store.agents[fqdn]
	clock := t0.Add(time.Hour)
	r.now = func() time.Time { return clock }

	t.Run("a new timestamp signed by the entity", func(t *testing.T) {
		entry := signedIssuance(t, r, r.signer, agent, t0.Add(30*time.Minute))
		assert.NoError(t, r.checkCountersigned(ctx, agent, entry))
		result, err := r.Submit(ctx, fqdn, entry)
		require.NoError(t, err)
		assert.Equal(t, SubmissionSubmitting, result.State)
		assert.Equal(t, dnsidcrypto.EntryHash(entry), result.EntryHash)
	})
	t.Run("after the registry's clock", func(t *testing.T) {
		err := r.checkCountersigned(ctx, agent, signedIssuance(t, r, r.signer, agent, clock.Add(time.Second)))
		assert.ErrorIs(t, err, ErrInvalidEntry)
		assert.ErrorContains(t, err, "after the registry's clock")
	})
	var otherKey map[string]any
	require.NoError(t, json.Unmarshal(testkeys.JWK(t, "ed25519-b"), &otherKey))
	t.Run("another entity key, both signatures valid", func(t *testing.T) {
		other := &fixtureSigner{priv: testkeys.Private(t, "ed25519-c-private")}
		key, err := NewPublicJWK(other.priv.Public().(ed25519.PublicKey))
		require.NoError(t, err)
		other.key = key
		err = r.checkCountersigned(ctx, agent, signedIssuance(t, r, other, agent, t0))
		assert.ErrorIs(t, err, ErrPreparationMismatch)
	})
	entry := signedIssuance(t, r, r.signer, agent, t0)
	for member, value := range map[string]any{
		"fqdn": "bob.agents.example.test",
		"gi":   "other.example.test",
		"ek":   otherKey,
		"ku":   otherKey,
	} {
		t.Run("another "+member, func(t *testing.T) {
			err := r.checkCountersigned(ctx, agent, withMember(t, entry, member, value))
			assert.ErrorIs(t, err, ErrPreparationMismatch)
		})
	}
}

// TestLoggedIssuanceChecksType: bytes at the head's index that are not an
// ISSUANCE, as a head stored wrong would point at, are not answered as
// the accepted ISSUANCE.
func TestLoggedIssuanceChecksType(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	ctx := context.Background()
	r, _, store := transitionRegistry(t)
	l := &memoryLog{}
	r.tlog = l
	agent := store.agents[fqdn]
	issuance, err := r.prepareIssuance(ctx, agent, t0)
	require.NoError(t, err)
	head, _, err := r.headAfter(agent, &PendingEntry{FQDN: fqdn, Type: dnsidlog.LogEventIssuance, Entry: issuance})
	require.NoError(t, err)
	event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: fqdn, Timestamp: t0, Reason: "keyCompromise"}
	revocation, err := r.signSuccessor(agent, head, event)
	require.NoError(t, err)
	_, err = l.Append(ctx, revocation)
	require.NoError(t, err)
	agent.Head = &ChainHead{Sequence: 0, Index: 0}

	_, err = r.loggedIssuance(ctx, agent, revocation)
	assert.ErrorIs(t, err, ErrPreparationMismatch)
}
