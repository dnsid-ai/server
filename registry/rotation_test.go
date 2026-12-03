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

package registry_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

// rotationChain is the chain a prepared entry names.
type rotationChain struct {
	Seq  *uint64         `json:"seq"`
	Prev string          `json:"prev_event_id"`
	Hash string          `json:"prev_state_hash"`
	Sigs json.RawMessage `json:"sigs"`
}

// parseRotation parses a prepared KEY_ROTATION as dnsid-go does and
// returns it with its event and chain.
func parseRotation(t *testing.T, entry []byte) (*c2sptlog.PreparedEvent, dnsidlog.LogEvent, rotationChain) {
	t.Helper()
	client, err := c2sptlog.New(entryLR(t, entry))
	require.NoError(t, err)
	prepared, err := client.ParsePreparedEvent(entry)
	require.NoError(t, err)
	event, err := prepared.Event()
	require.NoError(t, err)
	var chain rotationChain
	require.NoError(t, json.Unmarshal(entry, &chain))
	return prepared, event, chain
}

// newKey is the ed25519-c fixture as the key an agent rotates to.
func newKey(t *testing.T) registry.OperationalKey {
	t.Helper()
	key, err := registry.ParseOperationalKey(testkeys.JWK(t, "ed25519-c"))
	require.NoError(t, err)
	return key
}

// TestPrepareKeyRotation: an ACTIVE agent gets the KEY_ROTATION entry of
// its stream at the registry's clock to the second, naming its key and
// carrying the new one, chained to its ISSUANCE at seq 1 and unsigned;
// both operational signatures over its signed bytes complete it, and
// nothing is written.
func TestPrepareKeyRotation(t *testing.T) {
	ctx := context.Background()
	l := openLog(t)
	s := newRevoking(t, l, nil)
	s.activate(t)
	before := s.agent(t)
	s.elapsed.Store(int64(1500 * time.Millisecond))

	entry, err := s.r.PrepareKeyRotation(ctx, recordFQDN, testkeys.Thumbprint(t, "ed25519-a"), newKey(t))
	require.NoError(t, err)

	prepared, event, chain := parseRotation(t, entry)
	assert.Equal(t, recordLR(before), entryLR(t, entry), "the agent's stream")
	assert.Equal(t, dnsidlog.LogEventKeyRotation, event.Type)
	assert.Equal(t, recordFQDN, event.Domain)
	assert.True(t, event.Timestamp.Equal(t0.Add(time.Second)), "the clock to the second, got %s", event.Timestamp)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), event.PreviousOperationalThumbprint)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-c"), event.NewOperationalThumbprint)
	kid, _ := event.NewOperationalPublicKey.KeyID()
	assert.Equal(t, newKey(t).KID(), kid)
	require.NotNil(t, chain.Seq)
	assert.Equal(t, uint64(1), *chain.Seq)
	assert.Equal(t, before.Head.EventID, chain.Prev)
	assert.Equal(t, before.Head.StateHash, chain.Hash)
	issued, err := c2sptlog.New(entryLR(t, s.entry))
	require.NoError(t, err)
	issuance, err := issued.ParsePreparedEvent(s.entry)
	require.NoError(t, err)
	assert.Equal(t, c2sptlog.EventID(issuance.SignedBytes()), chain.Prev, "the ISSUANCE's event ID")
	assert.Nil(t, chain.Sigs, "no signature")
	assert.ElementsMatch(t, []c2sptlog.SignerRole{c2sptlog.SignerPreviousOperational, c2sptlog.SignerNewOperational}, prepared.RequiredSignatures())

	t.Run("both operational signatures complete it", func(t *testing.T) {
		oldSig, err := keyProvider(t, "ed25519-a-private").Sign(prepared.SignedBytes())
		require.NoError(t, err)
		newSig, err := keyProvider(t, "ed25519-c-private").Sign(prepared.SignedBytes())
		require.NoError(t, err)
		event.PreviousOperationalKid, event.PreviousOperationalSignature = oldSig.Kid, base64.RawURLEncoding.EncodeToString(oldSig.Signature)
		event.NewOperationalKid, event.NewOperationalSignature = newSig.Kid, base64.RawURLEncoding.EncodeToString(newSig.Signature)
		client, err := c2sptlog.New(entryLR(t, entry))
		require.NoError(t, err)
		signed, err := client.PrepareEventWithChain(event, c2sptlog.Chain{Sequence: *chain.Seq, PreviousEventID: chain.Prev, PreviousStateHash: chain.Hash})
		require.NoError(t, err)
		raw, err := signed.Bytes()
		require.NoError(t, err)
		reparsed, got, _ := parseRotation(t, raw)
		assert.Equal(t, prepared.SignedBytes(), reparsed.SignedBytes())
		prev, err := base64.RawURLEncoding.DecodeString(got.PreviousOperationalSignature)
		require.NoError(t, err)
		next, err := base64.RawURLEncoding.DecodeString(got.NewOperationalSignature)
		require.NoError(t, err)
		assert.True(t, ed25519.Verify(testkeys.Public(t, "ed25519-a"), reparsed.SignedBytes(), prev), "prev_op verifies")
		assert.True(t, ed25519.Verify(testkeys.Public(t, "ed25519-c"), reparsed.SignedBytes(), next), "new_op verifies")
	})

	again, err := s.r.PrepareKeyRotation(ctx, "ABABABABABABABAB.agents.example.test.", testkeys.Thumbprint(t, "ed25519-a"), newKey(t))
	require.NoError(t, err)
	assert.Equal(t, entry, again, "the same second, a name spelled otherwise: the same bytes")

	assert.Equal(t, before, s.agent(t), "the agent is unchanged")
	status, err := s.r.Status(ctx, recordFQDN)
	require.NoError(t, err)
	assert.Empty(t, status.Pending, "nothing journaled")
	assertLogSize(t, l, 1)
}

// TestPrepareKeyRotationBehindJournaledIssuance: an ISSUANCE the log has
// not taken counts as submitted, so the rotation chains to it at seq 1
// with the ACTIVE hash it implies.
func TestPrepareKeyRotationBehindJournaledIssuance(t *testing.T) {
	ctx := context.Background()
	l := &faultyLog{Log: openLog(t), appendErr: errors.New("the log refuses the entry")}
	s := newRevoking(t, l, nil)
	submitted, err := s.r.Submit(ctx, recordFQDN, s.entry)
	require.NoError(t, err)
	require.Equal(t, registry.SubmissionQueued, submitted.State)
	pending, err := registry.ResumeAcknowledged(ctx, s.r, recordFQDN)
	require.NoError(t, err)
	require.True(t, pending, "the ISSUANCE stays journaled")
	require.Equal(t, dnsidlog.AgentStateProvisioning, s.agent(t).State)

	entry, err := s.r.PrepareKeyRotation(ctx, recordFQDN, testkeys.Thumbprint(t, "ed25519-a"), newKey(t))
	require.NoError(t, err)

	_, event, chain := parseRotation(t, entry)
	assert.Equal(t, dnsidlog.LogEventKeyRotation, event.Type)
	require.NotNil(t, chain.Seq)
	assert.Equal(t, uint64(1), *chain.Seq)
	head, err := registry.IssuanceHead(recordFQDN, registry.LoggedEntry{Entry: s.entry})
	require.NoError(t, err)
	assert.Equal(t, head.EventID, chain.Prev)
	assert.Equal(t, head.StateHash, chain.Hash)
	assertLogSize(t, l, 0)
}

// TestPrepareKeyRotationKID: previous_key_id is the current key's kid or
// its thumbprint, for an agent whose kid is not its thumbprint.
func TestPrepareKeyRotationKID(t *testing.T) {
	ctx := context.Background()
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, TransparencyLog: openLog(t)})

	public := renamed(t, "ed25519-a", "agent-key-1")
	key, err := registry.ParseOperationalKey(public)
	require.NoError(t, err)
	agent, err := r.Create(ctx, registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.NoError(t, err)
	prepared, err := r.PreparedIssuance(ctx, agent.FQDN)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "operational.json")
	require.NoError(t, os.WriteFile(path, renamed(t, "ed25519-a-private", "agent-key-1"), 0o600))
	kp, err := dnsid.NewLocalKeyProvider(path)
	require.NoError(t, err)
	_, err = activate(ctx, r, agent.FQDN, countersign(t, entryLR(t, prepared), prepared, kp))
	require.NoError(t, err)

	for _, previous := range []string{"agent-key-1", testkeys.Thumbprint(t, "ed25519-a")} {
		entry, err := r.PrepareKeyRotation(ctx, agent.FQDN, previous, newKey(t))
		require.NoError(t, err, previous)
		_, event, _ := parseRotation(t, entry)
		assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), event.PreviousOperationalThumbprint, previous)
	}
	_, err = r.PrepareKeyRotation(ctx, agent.FQDN, "agent-key-2", newKey(t))
	require.ErrorIs(t, err, registry.ErrStaleKey)
	assert.Contains(t, err.Error(), "the key the ku document serves", "the message says where the current key is")
}

// renamed is the fixture with its kid replaced.
func renamed(t *testing.T, name, kid string) []byte {
	t.Helper()
	var members map[string]any
	require.NoError(t, json.Unmarshal(testkeys.JWK(t, name), &members))
	members["kid"] = kid
	raw, err := json.Marshal(members)
	require.NoError(t, err)
	return raw
}

// TestPrepareKeyRotationRefused: each refusal writes nothing and names
// its error.
func TestPrepareKeyRotationRefused(t *testing.T) {
	ctx := context.Background()
	current := testkeys.Thumbprint(t, "ed25519-a")
	cases := []struct {
		name     string
		setup    func(t *testing.T, s *revoking)
		fqdn     string
		previous string
		key      func(t *testing.T, s *revoking) registry.OperationalKey
		want     error
		from     dnsidlog.AgentState
	}{
		{name: "never submitted", from: dnsidlog.AgentStateProvisioning},
		{name: "revoked", setup: func(t *testing.T, s *revoking) {
			s.activate(t)
			_, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
			require.NoError(t, err)
		}, from: dnsidlog.AgentStateRevoked},
		{name: "retired", setup: func(t *testing.T, s *revoking) {
			s.activate(t)
			_, err := s.r.Retire(ctx, recordFQDN, "")
			require.NoError(t, err)
		}, from: dnsidlog.AgentStateRetired},
		{name: "another previous key", previous: testkeys.Thumbprint(t, "ed25519-b"), want: registry.ErrStaleKey},
		{name: "the current key again", key: func(t *testing.T, _ *revoking) registry.OperationalKey {
			key, _ := publicJWK(t)
			return key
		}, want: registry.ErrInvalidOperationalKey},
		{name: "key metadata makes the entry too large", key: func(t *testing.T, _ *revoking) registry.OperationalKey {
			raw := testkeys.JWK(t, "ed25519-c")
			key, err := registry.ParseOperationalKey(json.RawMessage(withMember(raw, `"padding":"`+strings.Repeat("x", 1<<16)+`"`)))
			require.NoError(t, err)
			return key
		}, want: registry.ErrInvalidOperationalKey},
		{name: "the entity key", key: func(t *testing.T, s *revoking) registry.OperationalKey {
			raw, err := json.Marshal(s.r.EntityKey())
			require.NoError(t, err)
			key, err := registry.ParseOperationalKey(raw)
			require.NoError(t, err)
			return key
		}, want: registry.ErrInvalidOperationalKey},
		{name: "unknown name", fqdn: "cdcdcdcdcdcdcdcd.agents.example.test", want: registry.ErrAgentNotFound},
		{name: "not a name", fqdn: "not a name", want: registry.ErrInvalidDomain},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := openLog(t)
			s := newRevoking(t, l, nil)
			if c.setup != nil {
				c.setup(t, s)
			} else if c.from == "" {
				s.activate(t)
			}
			before := s.agent(t)
			size, err := l.Size(ctx)
			require.NoError(t, err)
			fqdn, previous, key := recordFQDN, current, newKey(t)
			if c.fqdn != "" {
				fqdn = c.fqdn
			}
			if c.previous != "" {
				previous = c.previous
			}
			if c.key != nil {
				key = c.key(t, s)
			}

			entry, err := s.r.PrepareKeyRotation(ctx, fqdn, previous, key)
			assert.Nil(t, entry)
			if c.from != "" {
				var refused *registry.TransitionError
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, c.from, refused.From)
				assert.Equal(t, dnsidlog.AgentStateActive, refused.To)
			} else {
				require.ErrorIs(t, err, c.want)
			}
			assert.Equal(t, before, s.agent(t), "the agent is unchanged")
			assertLogSize(t, l, size)
		})
	}
}

// signRotation signs a prepared KEY_ROTATION with previous as prev_op and
// next as new_op, leaving out a nil one, after edit changes the event and
// chain.
func signRotation(t *testing.T, entry []byte, previous, next *dnsid.LocalKeyProvider, edit func(*dnsidlog.LogEvent, *c2sptlog.Chain)) []byte {
	t.Helper()
	_, event, fields := parseRotation(t, entry)
	chain := c2sptlog.Chain{Sequence: *fields.Seq, PreviousEventID: fields.Prev, PreviousStateHash: fields.Hash}
	if edit != nil {
		edit(&event, &chain)
	}
	client, err := c2sptlog.New(entryLR(t, entry))
	require.NoError(t, err)
	unsigned, err := client.PrepareEventWithChain(event, chain)
	require.NoError(t, err)
	if previous != nil {
		sig, err := previous.Sign(unsigned.SignedBytes())
		require.NoError(t, err)
		event.PreviousOperationalKid, event.PreviousOperationalSignature = sig.Kid, base64.RawURLEncoding.EncodeToString(sig.Signature)
	}
	if next != nil {
		sig, err := next.Sign(unsigned.SignedBytes())
		require.NoError(t, err)
		event.NewOperationalKid, event.NewOperationalSignature = sig.Kid, base64.RawURLEncoding.EncodeToString(sig.Signature)
	}
	signed, err := client.PrepareEventWithChain(event, chain)
	require.NoError(t, err)
	raw, err := signed.Bytes()
	require.NoError(t, err)
	return raw
}

// preparedRotation prepares the ACTIVE agent's rotation from ed25519-a to
// ed25519-c and signs it with both.
func preparedRotation(t *testing.T, s *revoking) []byte {
	t.Helper()
	entry, err := s.r.PrepareKeyRotation(context.Background(), recordFQDN, testkeys.Thumbprint(t, "ed25519-a"), newKey(t))
	require.NoError(t, err)
	return signRotation(t, entry, keyProvider(t, "ed25519-a-private"), keyProvider(t, "ed25519-c-private"), nil)
}

// TestSubmitKeyRotation: a signed KEY_ROTATION is journaled and answered
// submitting with the old key still current; once the resume pending
// process finishes it, the new key is the agent's, the head is the entry
// and the agent stays ACTIVE. The same bytes answer from the queue, then
// from the head, and a copy signed otherwise is refused.
func TestSubmitKeyRotation(t *testing.T) {
	ctx := context.Background()
	l := openLog(t)
	s := newRevoking(t, l, nil)
	s.activate(t)
	issued := s.agent(t).Head
	s.elapsed.Store(int64(1500 * time.Millisecond))
	unsigned, err := s.r.PrepareKeyRotation(ctx, recordFQDN, testkeys.Thumbprint(t, "ed25519-a"), newKey(t))
	require.NoError(t, err)
	entry := signRotation(t, unsigned, keyProvider(t, "ed25519-a-private"), keyProvider(t, "ed25519-c-private"), nil)
	prepared, _, _ := parseRotation(t, entry)
	id := c2sptlog.EventID(prepared.SignedBytes())

	result, err := s.r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	assert.Equal(t, &registry.Submission{State: registry.SubmissionQueued, EntryHash: dnsidcrypto.EntryHash(entry)}, result)
	assert.Equal(t, testkeys.Public(t, "ed25519-a"), s.agent(t).OperationalKey.Public(), "the old key until the log holds the entry")
	status, err := s.r.Status(ctx, recordFQDN)
	require.NoError(t, err)
	require.Len(t, status.Pending, 1)
	assert.Equal(t, registry.PendingPosition{Type: dnsidlog.LogEventKeyRotation, Sequence: 1, EventID: id, EntryHash: dnsidcrypto.EntryHash(entry), QueuedAt: status.Pending[0].QueuedAt}, status.Pending[0])
	assert.False(t, status.Pending[0].QueuedAt.IsZero())
	assert.Equal(t, registry.DNSPending, status.DNS)
	assertLogSize(t, l, 1)

	again, err := s.r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	assert.Equal(t, registry.SubmissionQueued, again.State, "the same bytes while queued")

	left, err := s.r.ResumePending(ctx)
	require.NoError(t, err)
	assert.Empty(t, left)
	stored := s.agent(t)
	assert.Equal(t, dnsidlog.AgentStateActive, stored.State)
	assert.Equal(t, testkeys.Public(t, "ed25519-c"), stored.OperationalKey.Public())
	require.NotNil(t, stored.Head)
	assert.Equal(t, dnsidlog.LogEventKeyRotation, stored.Head.Type)
	assert.Equal(t, uint64(1), stored.Head.Sequence)
	assert.Equal(t, id, stored.Head.EventID)
	assert.Equal(t, dnsidcrypto.EntryHash(entry), stored.Head.EntryHash)
	assert.Equal(t, uint64(1), stored.Head.Index)
	assert.NotEqual(t, issued.StateHash, stored.Head.StateHash, "the state hash names the new key")
	assert.True(t, stored.Head.Timestamp.Equal(t0.Add(time.Second)), "the entry's ts, got %s", stored.Head.Timestamp)
	rotations := entriesOf(t, l, dnsidlog.LogEventKeyRotation)
	require.Len(t, rotations, 1)
	logged, err := rotations[0].Bytes()
	require.NoError(t, err)
	assert.Equal(t, entry, logged, "the exact bytes")
	status, err = s.r.Status(ctx, recordFQDN)
	require.NoError(t, err)
	assert.Empty(t, status.Pending)
	assert.Equal(t, id, status.Head.EventID)

	accepted, err := s.r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	assert.Equal(t, registry.SubmissionLogged, accepted.State, "the same bytes at the head")
	assert.Equal(t, uint64(1), accepted.Index)
	assert.Equal(t, status.Head.LogRef, accepted.LogRef)
	assert.Equal(t, stored.OperationalKey.KID(), accepted.KeyID, "the new key's kid")

	_, err = s.r.Submit(ctx, recordFQDN, append([]byte("{ "), entry[1:]...))
	assert.ErrorIs(t, err, registry.ErrInvalidEntry, "a copy not in canonical form is not the entry at the head")
	for name, copied := range map[string][]byte{
		"unsigned":                         unsigned,
		"signed by the previous key alone": signRotation(t, unsigned, keyProvider(t, "ed25519-a-private"), nil, nil),
	} {
		result, err := s.r.Submit(ctx, recordFQDN, copied)
		assert.Nil(t, result, name)
		assert.ErrorIs(t, err, registry.ErrStaleChain, "%s: the head's event ID, not its bytes, checked as a new rotation", name)
	}
}

// TestSubmitKeyRotationLogRefuses: while the log refuses the append the
// row stays and the stored key is the old one, while the projected key is
// the new one, so a second prepare chains from the queued rotation.
func TestSubmitKeyRotationLogRefuses(t *testing.T) {
	ctx := context.Background()
	l := &faultyLog{Log: openLog(t)}
	s := newRevoking(t, l, nil)
	s.activate(t)
	l.appendErr = errors.New("the log refuses the entry")
	entry := preparedRotation(t, s)

	result, err := s.r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	require.Equal(t, registry.SubmissionQueued, result.State)
	left, err := s.r.ResumePending(ctx)
	require.NoError(t, err)
	require.Len(t, left, 1)
	assert.Equal(t, dnsidlog.LogEventKeyRotation, left[0].Type)
	stored := s.agent(t)
	assert.Equal(t, testkeys.Public(t, "ed25519-a"), stored.OperationalKey.Public(), "the stored key is the old one")
	assert.Equal(t, dnsidlog.LogEventIssuance, stored.Head.Type)
	status, err := s.r.Status(ctx, recordFQDN)
	require.NoError(t, err)
	assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventKeyRotation}, pendingTypes(status))

	_, err = s.r.PrepareKeyRotation(ctx, recordFQDN, testkeys.Thumbprint(t, "ed25519-a"), registry.OperationalKey{})
	require.ErrorIs(t, err, registry.ErrStaleKey, "the projected key is the new one")
	assert.Contains(t, err.Error(), "the new key of a rotation still pending", "ku serves the old key until the rotation is in the log")
	b, err := registry.ParseOperationalKey(testkeys.JWK(t, "ed25519-b"))
	require.NoError(t, err)
	next, err := s.r.PrepareKeyRotation(ctx, recordFQDN, testkeys.Thumbprint(t, "ed25519-c"), b)
	require.NoError(t, err)
	queued, _, _ := parseRotation(t, entry)
	_, event, chain := parseRotation(t, next)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-c"), event.PreviousOperationalThumbprint)
	require.NotNil(t, chain.Seq)
	assert.Equal(t, uint64(2), *chain.Seq)
	assert.Equal(t, c2sptlog.EventID(queued.SignedBytes()), chain.Prev, "chained to the queued rotation")
}

// TestSubmitKeyRotationWaitsForTheClaim: a rotation sent while the
// ISSUANCE's append holds the agent waits for the claim instead of
// answering ErrEntryBusy, then journals behind the ISSUANCE.
func TestSubmitKeyRotationWaitsForTheClaim(t *testing.T) {
	ctx := context.Background()
	l := &faultyLog{Log: openLog(t), started: make(chan struct{}, 1), release: make(chan struct{})}
	s := newRevoking(t, l, nil)
	issued, err := s.r.Submit(ctx, recordFQDN, s.entry)
	require.NoError(t, err)
	require.Equal(t, registry.SubmissionQueued, issued.State)
	entry := preparedRotation(t, s)

	resumed := make(chan error, 1)
	go func() {
		_, err := registry.ResumeNext(ctx, s.r)
		resumed <- err
	}()
	<-l.started
	type answer struct {
		result *registry.Submission
		err    error
	}
	submitted := make(chan answer, 1)
	go func() {
		result, err := s.r.Submit(ctx, recordFQDN, entry)
		submitted <- answer{result, err}
	}()
	select {
	case got := <-submitted:
		t.Fatalf("the rotation answered while the ISSUANCE's append held the agent: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	close(l.release)
	require.NoError(t, <-resumed)
	got := <-submitted
	require.NoError(t, got.err)
	assert.Equal(t, registry.SubmissionQueued, got.result.State)
	status, err := s.r.Status(ctx, recordFQDN)
	require.NoError(t, err)
	assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventKeyRotation}, pendingTypes(status), "journaled behind the ISSUANCE")
}

// TestSubmitKeyRotationRefused: each refusal journals nothing, changes
// nothing and names its error.
func TestSubmitKeyRotationRefused(t *testing.T) {
	ctx := context.Background()
	a, c := func(t *testing.T) *dnsid.LocalKeyProvider { return keyProvider(t, "ed25519-a-private") }, func(t *testing.T) *dnsid.LocalKeyProvider { return keyProvider(t, "ed25519-c-private") }
	withKey := func(t *testing.T, name string) func(*dnsidlog.LogEvent, *c2sptlog.Chain) {
		key, err := jwk.ParseKey(testkeys.JWK(t, name))
		require.NoError(t, err)
		return func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) {
			e.NewOperationalPublicKey, e.NewOperationalThumbprint = key, testkeys.Thumbprint(t, name)
		}
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, s *revoking)
		fqdn  string
		entry func(t *testing.T, s *revoking, prepared []byte) []byte
		want  error
		from  dnsidlog.AgentState
	}{
		{name: "not an entry", entry: func(*testing.T, *revoking, []byte) []byte { return []byte(`{"type":"KEY_ROTATION"}`) }, want: registry.ErrInvalidEntry},
		{name: "after the clock", entry: func(t *testing.T, _ *revoking, p []byte) []byte {
			return signRotation(t, p, a(t), c(t), func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) { e.Timestamp = t0.Add(time.Hour) })
		}, want: registry.ErrInvalidEntry},
		{name: "before the ISSUANCE", entry: func(t *testing.T, _ *revoking, p []byte) []byte {
			return signRotation(t, p, a(t), c(t), func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) { e.Timestamp = t0.Add(-time.Second) })
		}, want: registry.ErrInvalidEntry},
		{name: "before the ISSUANCE, under a head stored without ts", setup: func(t *testing.T, s *revoking) {
			agent := s.agent(t)
			agent.Head.Timestamp = time.Time{}
			require.NoError(t, s.store.UpdateAgent(ctx, agent))
		}, entry: func(t *testing.T, _ *revoking, p []byte) []byte {
			return signRotation(t, p, a(t), c(t), func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) { e.Timestamp = t0.Add(-time.Second) })
		}, want: registry.ErrInvalidEntry},
		{name: "the current key as the new key", entry: func(t *testing.T, _ *revoking, p []byte) []byte {
			return signRotation(t, p, a(t), a(t), withKey(t, "ed25519-a"))
		}, want: registry.ErrInvalidEntry},
		{name: "the entity key as the new key", entry: func(t *testing.T, s *revoking, p []byte) []byte {
			raw, err := json.Marshal(s.r.EntityKey())
			require.NoError(t, err)
			key, err := jwk.ParseKey(raw)
			require.NoError(t, err)
			return signRotation(t, p, a(t), c(t), func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) {
				e.NewOperationalPublicKey, e.NewOperationalThumbprint = key, dnsidcrypto.Thumbprint(s.r.EntityKey().Public())
			})
		}, want: registry.ErrInvalidEntry},
		{name: "a new key the registry refuses", entry: func(t *testing.T, _ *revoking, p []byte) []byte {
			key, err := jwk.ParseKey(testkeys.JWK(t, "ed25519-c"))
			require.NoError(t, err)
			require.NoError(t, key.Set(jwk.KeyOpsKey, []string{"sign"}), "dnsid-go takes it; ParseOperationalKey wants verify")
			return signRotation(t, p, a(t), c(t), func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) { e.NewOperationalPublicKey = key })
		}, want: registry.ErrInvalidEntry},
		{name: "not canonical", entry: func(t *testing.T, _ *revoking, p []byte) []byte {
			signed := signRotation(t, p, a(t), c(t), nil)
			return append([]byte("{ "), signed[1:]...)
		}, want: registry.ErrInvalidEntry},
		{name: "another agent's", entry: func(t *testing.T, _ *revoking, p []byte) []byte {
			return signRotation(t, p, a(t), c(t), func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) { e.Domain = "efefefefefefefef.agents.example.test" })
		}, want: registry.ErrPreparationMismatch},
		{name: "revoked since it was prepared", setup: func(t *testing.T, s *revoking) {
			_, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
			require.NoError(t, err)
		}, from: dnsidlog.AgentStateRevoked},
		{name: "a stale key", entry: func(t *testing.T, _ *revoking, p []byte) []byte {
			return signRotation(t, p, a(t), c(t), func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) {
				e.PreviousOperationalThumbprint = testkeys.Thumbprint(t, "ed25519-b")
			})
		}, want: registry.ErrStaleKey},
		{name: "a stale chain", entry: func(t *testing.T, _ *revoking, p []byte) []byte {
			return signRotation(t, p, a(t), c(t), func(_ *dnsidlog.LogEvent, ch *c2sptlog.Chain) { ch.Sequence = 2 })
		}, want: registry.ErrStaleChain},
		{name: "the previous key alone", entry: func(t *testing.T, _ *revoking, p []byte) []byte { return signRotation(t, p, a(t), nil, nil) }, want: registry.ErrSignatureInvalid},
		{name: "prev_op by another key", entry: func(t *testing.T, _ *revoking, p []byte) []byte {
			return signRotation(t, p, keyProvider(t, "ed25519-c-private"), c(t), nil)
		}, want: registry.ErrSignatureInvalid},
		{name: "unknown name", fqdn: "cdcdcdcdcdcdcdcd.agents.example.test", want: registry.ErrAgentNotFound},
		{name: "not a name", fqdn: "not a name", want: registry.ErrInvalidDomain},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := openLog(t)
			j := registry.NewMemoryJournal()
			s := newRevoking(t, l, j)
			s.activate(t)
			prepared, err := s.r.PrepareKeyRotation(ctx, recordFQDN, testkeys.Thumbprint(t, "ed25519-a"), newKey(t))
			require.NoError(t, err)
			entry := signRotation(t, prepared, a(t), c(t), nil)
			if tc.entry != nil {
				entry = tc.entry(t, s, prepared)
			}
			if tc.setup != nil {
				tc.setup(t, s)
			}
			before := s.agent(t)
			queued, err := j.List(ctx)
			require.NoError(t, err)
			size, err := l.Size(ctx)
			require.NoError(t, err)
			fqdn := recordFQDN
			if tc.fqdn != "" {
				fqdn = tc.fqdn
			}

			result, err := s.r.Submit(ctx, fqdn, entry)
			assert.Nil(t, result)
			if tc.from != "" {
				var refused *registry.TransitionError
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, tc.from, refused.From)
			} else {
				require.ErrorIs(t, err, tc.want)
			}
			assert.Equal(t, before, s.agent(t), "the agent is unchanged")
			after, err := j.List(ctx)
			require.NoError(t, err)
			assert.Len(t, after, len(queued), "nothing journaled")
			assertLogSize(t, l, size)
		})
	}
}

// TestKeyRotationsInARow: a second rotation chains from the first, one
// after the other or both queued, and the first's bytes are ErrStaleChain
// once the second is the head, whatever the clock.
func TestKeyRotationsInARow(t *testing.T) {
	ctx := context.Background()
	d, err := registry.ParseOperationalKey(testkeys.JWK(t, "ed25519-d"))
	require.NoError(t, err)
	submit := func(t *testing.T, s *revoking, entry []byte) {
		t.Helper()
		result, err := s.r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		require.Equal(t, registry.SubmissionQueued, result.State)
	}
	resume := func(t *testing.T, s *revoking) {
		t.Helper()
		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		require.Empty(t, left)
	}
	second := func(t *testing.T, s *revoking) []byte {
		t.Helper()
		unsigned, err := s.r.PrepareKeyRotation(ctx, recordFQDN, testkeys.Thumbprint(t, "ed25519-c"), d)
		require.NoError(t, err)
		return signRotation(t, unsigned, keyProvider(t, "ed25519-c-private"), keyProvider(t, "ed25519-d-private"), nil)
	}
	assertSecondIsHead := func(t *testing.T, s *revoking, entry []byte) {
		t.Helper()
		agent := s.agent(t)
		assert.Equal(t, testkeys.Public(t, "ed25519-d"), agent.OperationalKey.Public())
		require.NotNil(t, agent.Head)
		assert.Equal(t, dnsidlog.LogEventKeyRotation, agent.Head.Type)
		assert.Equal(t, uint64(2), agent.Head.Sequence)
		assert.Equal(t, uint64(2), agent.Head.Index)
		assert.Equal(t, dnsidcrypto.EntryHash(entry), agent.Head.EntryHash)
		entity := dnsidcrypto.Thumbprint(s.r.EntityKey().Public())
		assert.Equal(t, dnsidcrypto.StateHash(recordFQDN, string(dnsidlog.AgentStateActive), entity, testkeys.Thumbprint(t, "ed25519-d")), agent.Head.StateHash)
	}
	oneAfterTheOther := func(t *testing.T, advance time.Duration) (*revoking, []byte, []byte) {
		t.Helper()
		l := openLog(t)
		s := newRevoking(t, l, registry.NewMemoryJournal())
		s.activate(t)
		first := preparedRotation(t, s)
		submit(t, s, first)
		resume(t, s)
		s.elapsed.Store(int64(advance))

		next := second(t, s)
		_, event, chain := parseRotation(t, next)
		firstPrepared, _, _ := parseRotation(t, first)
		require.NotNil(t, chain.Seq)
		assert.Equal(t, uint64(2), *chain.Seq)
		assert.Equal(t, c2sptlog.EventID(firstPrepared.SignedBytes()), chain.Prev, "chained to the first")
		assert.Equal(t, testkeys.Thumbprint(t, "ed25519-c"), event.PreviousOperationalThumbprint)
		submit(t, s, next)
		resume(t, s)
		assertSecondIsHead(t, s, next)
		assertLogSize(t, l, 3)
		return s, first, next
	}

	t.Run("one after the other", func(t *testing.T) {
		s, first, next := oneAfterTheOther(t, 2*time.Second)
		result, err := s.r.Submit(ctx, recordFQDN, first)
		assert.Nil(t, result)
		assert.ErrorIs(t, err, registry.ErrStaleChain, "the stream has moved past the first")
		accepted, err := s.r.Submit(ctx, recordFQDN, next)
		require.NoError(t, err)
		assert.Equal(t, registry.SubmissionLogged, accepted.State)
		assert.Equal(t, uint64(2), accepted.Index)
	})
	t.Run("the same second", func(t *testing.T) {
		s, first, _ := oneAfterTheOther(t, 0)
		_, err := s.r.Submit(ctx, recordFQDN, first)
		assert.ErrorIs(t, err, registry.ErrStaleChain, "the answer does not depend on the clock")
	})
	t.Run("both queued, then one pass", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t)}
		s := newRevoking(t, l, registry.NewMemoryJournal())
		s.activate(t)
		l.broken = errors.New("the log is down")
		submit(t, s, preparedRotation(t, s))
		next := second(t, s)
		submit(t, s, next)
		assert.Equal(t, testkeys.Public(t, "ed25519-a"), s.agent(t).OperationalKey.Public(), "the old key while both are queued")

		l.broken = nil
		resume(t, s)
		assertSecondIsHead(t, s, next)
		assertLogSize(t, l, 3)
	})
}
