package registry_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

// issuanceRegistry is logRegistry: a registry with the given log and one
// agent registered under the ed25519-a key.
func issuanceRegistry(t *testing.T, l registry.TransparencyLog) (*registry.Registry, *recordingProvider, registry.Store, *registry.Agent) {
	t.Helper()
	return logRegistry(t, l)
}

// operationalProvider is the ed25519-a key as the dnsid.KeyProvider the
// agent countersigns with, loaded from the fixture through dnsid-go.
func operationalProvider(t *testing.T) *dnsid.LocalKeyProvider {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operational.json")
	require.NoError(t, os.WriteFile(path, testkeys.JWK(t, "ed25519-a-private"), 0o600))
	kp, err := dnsid.NewLocalKeyProvider(path)
	require.NoError(t, err)
	return kp
}

// countersign adds the agent's countersignature to the prepared bytes
// the way dnsid-go's client does and returns the entry to submit.
func countersign(t *testing.T, lr string, prepared []byte, kp dnsid.KeyProvider) []byte {
	t.Helper()
	client, err := c2sptlog.New(lr)
	require.NoError(t, err)
	event, err := client.ParsePreparedEvent(prepared)
	require.NoError(t, err)
	event, err = client.SignPreparedEvent(context.Background(), event, c2sptlog.SignerOperationalCountersignature, kp)
	require.NoError(t, err)
	entry, err := client.PreparedEntryBytes(context.Background(), event)
	require.NoError(t, err)
	return entry
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// entryLR is the lr member of an entry: the stream it names.
func entryLR(t *testing.T, entry []byte) string {
	t.Helper()
	var envelope struct {
		LR string `json:"lr"`
	}
	require.NoError(t, json.Unmarshal(entry, &envelope))
	return envelope.LR
}

// TestPrepareIssuance: the preparation is an entity-signed ISSUANCE for
// the agent's stream that dnsid-go parses and that wants the operational
// countersignature, kept on the agent; a later call returns the same
// bytes; another state, an unknown name and a registry with no log are
// refused.
func TestPrepareIssuance(t *testing.T) {
	r, _, store, agent := issuanceRegistry(t, openLog(t))
	ctx := context.Background()

	prepared, existing, err := r.PrepareIssuance(ctx, recordFQDN)
	require.NoError(t, err)
	assert.False(t, existing)
	lr := entryLR(t, prepared)
	assert.Equal(t, r.Publication(agent).LogRef, lr, "the entry names the record's lr")
	ref, err := c2sptlog.ParseReference(lr)
	require.NoError(t, err)
	assert.Equal(t, c2sptlog.Reference{Scope: "public", LogPrefix: issuancePrefix, StreamID: agent.StreamID}, ref)

	client, err := c2sptlog.New(lr)
	require.NoError(t, err)
	event, err := client.ParsePreparedEvent(prepared)
	require.NoError(t, err, "dnsid-go accepts the preparation")
	parsed, err := event.Event()
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.LogEventIssuance, parsed.Type)
	assert.Equal(t, recordFQDN, parsed.Domain)
	assert.Equal(t, "example.test", parsed.GovernanceID)
	assert.True(t, parsed.Timestamp.Equal(t0), "the timestamp is the clock's, to the second")
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), parsed.InitialOperationalThumbprint)
	assert.Equal(t, r.EntityKey().KID(), parsed.InitialEntityThumbprint, "the entity key is the registry's")
	assert.Equal(t, r.EntityKey().KID(), parsed.InitialEntityKid)
	assert.NotEmpty(t, parsed.InitialEntitySignature, "the entity signed")
	assert.Empty(t, parsed.InitialOperationalSignature, "the agent has not")
	assert.Contains(t, event.RequiredSignatures(), c2sptlog.SignerOperationalCountersignature)

	stored, err := store.GetAgent(ctx, recordFQDN)
	require.NoError(t, err)
	require.NotNil(t, stored.Issuance)
	assert.Equal(t, registry.IssuancePrepared, stored.Issuance.State)
	assert.Equal(t, prepared, stored.Issuance.Prepared)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, stored.State, "preparing moves nothing")

	t.Run("replay", func(t *testing.T) {
		again, existing, err := r.PrepareIssuance(ctx, "Abababababababab.Agents.Example.Test.")
		require.NoError(t, err)
		assert.True(t, existing)
		assert.Equal(t, prepared, again)
	})
	t.Run("unknown agent", func(t *testing.T) {
		_, _, err := r.PrepareIssuance(ctx, "nobody.agents.example.test")
		assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	})
	t.Run("not a name", func(t *testing.T) {
		_, _, err := r.PrepareIssuance(ctx, "not a name")
		assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	})
	t.Run("an active agent with no preparation", func(t *testing.T) {
		r, _, store, _ := issuanceRegistry(t, openLog(t))
		putInState(t, store, dnsidlog.AgentStateActive)
		_, _, err := r.PrepareIssuance(ctx, recordFQDN)
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateActive, refused.From)
	})
	t.Run("no log", func(t *testing.T) {
		r, _, _, _ := issuanceRegistry(t, nil)
		_, _, err := r.PrepareIssuance(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrNoTransparencyLog)
	})
}

// putInState moves the registered agent to state in the store directly,
// past the registry.
func putInState(t *testing.T, store registry.Store, state dnsidlog.AgentState) {
	t.Helper()
	agent, err := store.GetAgent(context.Background(), recordFQDN)
	require.NoError(t, err)
	agent.State = state
	require.NoError(t, store.UpdateAgent(context.Background(), agent))
}

// activate submits entry, resumes it as Run does and submits the
// same bytes again: a synchronous activation, for tests that start from it.
func activate(ctx context.Context, r *registry.Registry, fqdn string, entry []byte) (*registry.Issuance, error) {
	result, err := r.Activate(ctx, fqdn, entry)
	if err != nil || result.State != registry.IssuanceSubmitting {
		return result, err
	}
	if err := registry.ResumeAcknowledged(ctx, r, fqdn); err != nil {
		return nil, err
	}
	return r.Activate(ctx, fqdn, entry)
}

// TestActivate is the done-when check on the registry side: the submit
// is acknowledged as submitting with the agent still PROVISIONING and its
// name handed to Run; resuming it appends it to a real log, the
// agent moves to ACTIVE with its records republished, and the same bytes
// then answer the accepted preparation without touching the log again.
func TestActivate(t *testing.T) {
	l := openLog(t)
	r, provider, store, _ := issuanceRegistry(t, l)
	ctx := context.Background()
	prepared, _, err := r.PrepareIssuance(ctx, recordFQDN)
	require.NoError(t, err)
	lr := entryLR(t, prepared)
	entry := countersign(t, lr, prepared, operationalProvider(t))

	submitting, err := r.Activate(ctx, recordFQDN, entry)
	require.NoError(t, err)
	assert.Equal(t, registry.IssuanceSubmitting, submitting.State)
	assert.Equal(t, sha256Hex(entry), submitting.EntryHash)
	stored, err := store.GetAgent(ctx, recordFQDN)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, stored.State)
	assertLogSize(t, l, 0)
	select {
	case name := <-registry.Acknowledged(r):
		assert.Equal(t, recordFQDN, name)
	default:
		t.Fatal("the acknowledged name is not on the channel Run reads")
	}

	require.NoError(t, registry.ResumeAcknowledged(ctx, r, recordFQDN))
	result, err := r.Activate(ctx, recordFQDN, entry)
	require.NoError(t, err)
	assert.Equal(t, registry.IssuanceAccepted, result.State)
	assert.Equal(t, sha256Hex(entry), result.EntryHash)
	assert.Equal(t, uint64(0), result.Index)
	assert.Equal(t, lr+"@0", result.LogRef)
	ref, index, err := c2sptlog.ParseFinalEventRef(dnsidlog.LogRef(result.LogRef))
	require.NoError(t, err)
	assert.Equal(t, lr, ref.String())
	assert.Equal(t, uint64(0), index)

	stored, err = store.GetAgent(ctx, recordFQDN)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, stored.State)
	assert.True(t, stored.LastTransitionAt.Equal(t0))
	assert.Equal(t, result, stored.Issuance, "the stored preparation is the result")
	assert.Equal(t, 1, provider.updates, "the records were republished")
	assert.Equal(t, 1, provider.publishes)

	bundle, err := l.ReadEntryBundle(ctx, 0, 1)
	require.NoError(t, err)
	assert.Equal(t, append(binary.BigEndian.AppendUint16(nil, uint16(len(entry))), entry...), bundle, "the entry is in the log as submitted")

	t.Run("submitted again", func(t *testing.T) {
		again, err := r.Activate(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, result, again)
		assert.Equal(t, 1, provider.updates, "nothing happened again")
		_, err = l.ReadEntryBundle(ctx, 0, 2)
		assert.Error(t, err, "the log still holds one entry")
	})
	t.Run("another entry after acceptance", func(t *testing.T) {
		_, err := activate(ctx, r, recordFQDN, []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrPreparationMismatch)
	})
	t.Run("a second preparation is the first", func(t *testing.T) {
		again, existing, err := r.PrepareIssuance(ctx, recordFQDN)
		require.NoError(t, err)
		assert.True(t, existing)
		assert.Equal(t, prepared, again)
	})
}

// TestActivateRefuses: each way a submission can be wrong is refused with
// its error, and nothing moves.
func TestActivateRefuses(t *testing.T) {
	ctx := context.Background()
	prepare := func(t *testing.T, l registry.TransparencyLog) (*registry.Registry, registry.Store, []byte, string) {
		t.Helper()
		r, _, store, _ := issuanceRegistry(t, l)
		prepared, _, err := r.PrepareIssuance(ctx, recordFQDN)
		require.NoError(t, err)
		lr := entryLR(t, prepared)
		return r, store, prepared, lr
	}
	stillProvisioning := func(t *testing.T, store registry.Store) {
		t.Helper()
		stored, err := store.GetAgent(ctx, recordFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, stored.State)
		assert.Equal(t, registry.IssuancePrepared, stored.Issuance.State)
	}

	t.Run("tampered", func(t *testing.T) {
		r, store, prepared, lr := prepare(t, openLog(t))
		entry := countersign(t, lr, prepared, operationalProvider(t))
		var envelope map[string]any
		require.NoError(t, json.Unmarshal(entry, &envelope))
		envelope["ts"] = int64(envelope["ts"].(float64)) + 1
		tampered, err := json.Marshal(envelope)
		require.NoError(t, err)
		_, err = activate(ctx, r, recordFQDN, tampered)
		assert.ErrorIs(t, err, registry.ErrPreparationMismatch)
		stillProvisioning(t, store)
	})
	t.Run("not countersigned", func(t *testing.T) {
		r, store, prepared, _ := prepare(t, openLog(t))
		_, err := activate(ctx, r, recordFQDN, prepared)
		assert.ErrorIs(t, err, registry.ErrSignatureInvalid)
		stillProvisioning(t, store)
	})
	t.Run("countersignature does not verify", func(t *testing.T) {
		r, store, prepared, lr := prepare(t, openLog(t))
		entry := countersign(t, lr, prepared, operationalProvider(t))
		var envelope map[string]any
		require.NoError(t, json.Unmarshal(entry, &envelope))
		sigs := envelope["sigs"].(map[string]any)
		op := sigs["op"].(map[string]any)
		sig, err := base64.RawURLEncoding.DecodeString(op["sig"].(string))
		require.NoError(t, err)
		sig[0] ^= 0xff // every byte of an Ed25519 signature is significant
		op["sig"] = base64.RawURLEncoding.EncodeToString(sig)
		forged, err := json.Marshal(envelope)
		require.NoError(t, err)
		_, err = activate(ctx, r, recordFQDN, forged)
		assert.ErrorIs(t, err, registry.ErrSignatureInvalid)
		stillProvisioning(t, store)
	})
	t.Run("not an entry", func(t *testing.T) {
		r, store, _, _ := prepare(t, openLog(t))
		for name, entry := range map[string][]byte{"not JSON": []byte("entry"), "empty object": []byte(`{}`), "another kind": []byte(`{"v":1,"kind":"other"}`)} {
			_, err := activate(ctx, r, recordFQDN, entry)
			assert.ErrorIs(t, err, registry.ErrInvalidEntry, name)
		}
		stillProvisioning(t, store)
	})
	t.Run("not an ISSUANCE", func(t *testing.T) {
		r, store, prepared, lr := prepare(t, openLog(t))
		entry := countersign(t, lr, prepared, operationalProvider(t))
		var envelope map[string]any
		require.NoError(t, json.Unmarshal(entry, &envelope))
		envelope["type"] = "RETIREMENT"
		retirement, err := json.Marshal(envelope)
		require.NoError(t, err)
		_, err = activate(ctx, r, recordFQDN, retirement)
		assert.ErrorIs(t, err, registry.ErrInvalidEntry)
		stillProvisioning(t, store)
	})
	t.Run("no preparation", func(t *testing.T) {
		r, _, _, _ := issuanceRegistry(t, openLog(t))
		_, err := activate(ctx, r, recordFQDN, []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrIssuanceNotPrepared)
	})
	t.Run("submitting with no pending entry", func(t *testing.T) {
		r, store, prepared, lr := prepare(t, openLog(t))
		entry := countersign(t, lr, prepared, operationalProvider(t))
		agent, err := store.GetAgent(ctx, recordFQDN)
		require.NoError(t, err)
		agent.Issuance.State, agent.Issuance.EntryHash = registry.IssuanceSubmitting, sha256Hex(entry)
		require.NoError(t, store.UpdateAgent(ctx, agent))
		_, err = activate(ctx, r, recordFQDN, entry)
		assert.ErrorIs(t, err, registry.ErrEntryIndeterminate, "nothing is journaled, so nothing is appended")
	})
	t.Run("agent left PROVISIONING", func(t *testing.T) {
		r, store, prepared, lr := prepare(t, openLog(t))
		entry := countersign(t, lr, prepared, operationalProvider(t))
		putInState(t, store, dnsidlog.AgentStateRevoked)
		_, err := activate(ctx, r, recordFQDN, entry)
		var refused *registry.TransitionError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, dnsidlog.AgentStateRevoked, refused.From)
	})
	t.Run("unknown agent", func(t *testing.T) {
		r, _, _, _ := issuanceRegistry(t, openLog(t))
		_, err := activate(ctx, r, "nobody.agents.example.test", []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrAgentNotFound)
		_, err = activate(ctx, r, "not a name", []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	})
	t.Run("no log", func(t *testing.T) {
		r, _, _, _ := issuanceRegistry(t, nil)
		_, err := activate(ctx, r, recordFQDN, []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrNoTransparencyLog)
	})
	t.Run("provider refuses the republish", func(t *testing.T) {
		l := openLog(t)
		r, provider, store, _ := issuanceRegistry(t, l)
		prepared, _, err := r.PrepareIssuance(ctx, recordFQDN)
		require.NoError(t, err)
		lr := entryLR(t, prepared)
		entry := countersign(t, lr, prepared, operationalProvider(t))
		provider.refuse = assert.AnError
		_, err = activate(ctx, r, recordFQDN, entry)
		require.ErrorIs(t, err, assert.AnError, "the background finish fails")
		assert.ErrorIs(t, err, registry.ErrEntryIndeterminate)
		stored, err := store.GetAgent(ctx, recordFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, stored.State, "the move rolled back")
		assert.Equal(t, registry.IssuanceSubmitting, stored.Issuance.State, "the entry is in the log, so the preparation stays in flight")

		again, err := r.Activate(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, registry.IssuanceSubmitting, again.State, "the same bytes are still submitting")
		provider.refuse = nil
		left, err := r.ResumePending(ctx)
		require.NoError(t, err)
		assert.Empty(t, left, "the pass finishes")
		result, err := r.Activate(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, registry.IssuanceAccepted, result.State)
		assert.Equal(t, uint64(0), result.Index)
		assert.Equal(t, 1, provider.updates)
		assertLogSize(t, l, 1)
	})
}

// TestPrepareAssignsStream: an agent from before streams gets one when
// its entry is prepared, and its record follows.
func TestPrepareAssignsStream(t *testing.T) {
	r, _, store, agent := issuanceRegistry(t, openLog(t))
	agent.StreamID = ""
	require.NoError(t, store.UpdateAgent(context.Background(), agent))
	prepared, _, err := r.PrepareIssuance(context.Background(), recordFQDN)
	require.NoError(t, err)
	stored, err := store.GetAgent(context.Background(), recordFQDN)
	require.NoError(t, err)
	assert.NotEmpty(t, stored.StreamID)
	assert.Equal(t, entryLR(t, prepared), r.Publication(stored).LogRef)
}

// TestCreateRefusesEntityKey: an agent cannot register the registry's
// entity key as its operational key, since no ISSUANCE entry can name
// one key twice.
func TestCreateRefusesEntityKey(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", Signer: fixtureSigner(t)})
	key, err := registry.ParseOperationalKey(testkeys.JWK(t, "ed25519-a"))
	require.NoError(t, err)
	_, err = r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrInvalidOperationalKey)
	assert.ErrorContains(t, err, "entity key")
}
