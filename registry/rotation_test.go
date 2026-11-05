package registry_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	submitted, err := s.r.Activate(ctx, recordFQDN, s.entry)
	require.NoError(t, err)
	require.Equal(t, registry.SubmissionSubmitting, submitted.State)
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
	agent, err := r.Create(ctx, registry.CreateRequest{OperationalKey: key})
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
	assert.Contains(t, err.Error(), "agent-key-1", "the message names the current kid")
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
			_, _, err := s.r.Revoke(ctx, recordFQDN, "keyCompromise")
			require.NoError(t, err)
		}, from: dnsidlog.AgentStateRevoked},
		{name: "retired", setup: func(t *testing.T, s *revoking) {
			s.activate(t)
			_, _, err := s.r.Retire(ctx, recordFQDN)
			require.NoError(t, err)
		}, from: dnsidlog.AgentStateRetired},
		{name: "another previous key", previous: testkeys.Thumbprint(t, "ed25519-b"), want: registry.ErrStaleKey},
		{name: "the current key again", key: func(t *testing.T, _ *revoking) registry.OperationalKey {
			key, _ := publicJWK(t)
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
