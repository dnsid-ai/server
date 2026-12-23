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
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/components/store/sqlite"
	dnsidcrypto "github.com/dnsid-ai/server/crypto"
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
	return keyProvider(t, "ed25519-a-private")
}

// keyProvider is the private fixture name as a dnsid.KeyProvider.
func keyProvider(t *testing.T, name string) *dnsid.LocalKeyProvider {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operational.json")
	require.NoError(t, os.WriteFile(path, testkeys.JWK(t, name), 0o600))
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

// entryLR is the lr member of an entry: the stream it names.
func entryLR(t *testing.T, entry []byte) string {
	t.Helper()
	var envelope struct {
		LR string `json:"lr"`
	}
	require.NoError(t, json.Unmarshal(entry, &envelope))
	return envelope.LR
}

// TestCreatePreparesIssuance: after Create, PreparedIssuance answers an
// entity-signed ISSUANCE for the agent's stream, timestamped at the
// registration, that dnsid-go parses and that wants the operational
// countersignature; it answers the same bytes later and writes nothing.
func TestCreatePreparesIssuance(t *testing.T) {
	ctx := context.Background()
	clock := t0
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{Entity: "example.test", ExternalURL: issuanceURL,
		DNSProvider: dnsmemory.New(0, "agents.example.test"), TransparencyLog: openLog(t), Now: func() time.Time { return clock }})
	key, _ := publicJWK(t)
	agent, err := r.Create(ctx, registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.NoError(t, err)
	prepared, err := r.PreparedIssuance(ctx, agent.FQDN)
	require.NoError(t, err)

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
	assert.True(t, parsed.Timestamp.Equal(t0), "the timestamp is the registration's, to the second")
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), parsed.InitialOperationalThumbprint)
	assert.Equal(t, r.EntityKey().KID(), parsed.InitialEntityThumbprint, "the entity key is the registry's")
	assert.Equal(t, r.EntityKey().KID(), parsed.InitialEntityKid)
	assert.NotEmpty(t, parsed.InitialEntitySignature, "the entity signed")
	assert.Empty(t, parsed.InitialOperationalSignature, "the agent has not")
	assert.Contains(t, event.RequiredSignatures(), c2sptlog.SignerOperationalCountersignature)

	stored, err := store.GetAgent(ctx, recordFQDN)
	require.NoError(t, err)

	t.Run("read later", func(t *testing.T) {
		clock = t0.Add(time.Hour)
		again, err := r.PreparedIssuance(ctx, "Abababababababab.Agents.Example.Test.")
		require.NoError(t, err)
		assert.Equal(t, prepared, again)
		after, err := store.GetAgent(ctx, recordFQDN)
		require.NoError(t, err)
		assert.Equal(t, stored, after, "reading writes nothing")
	})
	t.Run("unknown agent", func(t *testing.T) {
		_, err := r.PreparedIssuance(ctx, "nobody.agents.example.test")
		assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	})
	t.Run("not a name", func(t *testing.T) {
		_, err := r.PreparedIssuance(ctx, "not a name")
		assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	})
}

// TestPreparedIssuanceRebuilt: the entry PreparedIssuance builds from a
// stored agent is byte-identical to the one built from the agent Create
// held, in a memory and a file store, the file store reopened in between.
// The clock reads a nanosecond short of a second; the registry records the
// whole second.
func TestPreparedIssuanceRebuilt(t *testing.T) {
	ctx := context.Background()
	at := t0.Add(time.Second - time.Nanosecond)
	for name, reopen := range map[string]bool{"memory": false, "file": true} {
		t.Run(name, func(t *testing.T) {
			path := sqlite.Memory
			if reopen {
				path = filepath.Join(t.TempDir(), "store.db")
			}
			store, err := sqlite.Open(path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			opts := registry.Options{Entity: "example.test", ExternalURL: issuanceURL, Signer: fileSigner(t, "ed25519-c-private"),
				TransparencyLog: openLog(t), Now: func() time.Time { return at }}
			r := newRegistry(t, store, opts)
			key, _ := publicJWK(t)
			agent, err := r.Create(ctx, registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
			require.NoError(t, err)
			created, err := registry.PrepareIssuance(ctx, r, agent, agent.CreatedAt)
			require.NoError(t, err)
			if reopen {
				require.NoError(t, store.Close())
				store, err = sqlite.Open(path)
				require.NoError(t, err)
				t.Cleanup(func() { _ = store.Close() })
				r = newRegistry(t, store, opts)
			}
			stored, err := store.GetAgent(ctx, agent.FQDN)
			require.NoError(t, err)
			assert.True(t, stored.CreatedAt.Equal(at.Truncate(time.Second)), "created_at is the whole second")
			rebuilt, err := r.PreparedIssuance(ctx, agent.FQDN)
			require.NoError(t, err)
			assert.Equal(t, string(created), string(rebuilt))
		})
	}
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

// errStillPending is activate's answer when the resume leaves the entry
// in the journal; the cause is on the row.
var errStillPending = errors.New("the entry is still pending")

// activate submits entry, resumes it as Run does and submits the
// same bytes again: a synchronous activation, for tests that start from it.
func activate(ctx context.Context, r *registry.Registry, fqdn string, entry []byte) (*registry.Submission, error) {
	result, err := r.Submit(ctx, fqdn, entry)
	if err != nil || result.State != registry.SubmissionQueued {
		return result, err
	}
	pending, err := registry.ResumeAcknowledged(ctx, r, fqdn)
	if err != nil {
		return nil, err
	}
	if pending {
		return nil, errStillPending
	}
	return r.Submit(ctx, fqdn, entry)
}

// TestSubmitIssuance is the done-when check on the registry side: the submit
// is acknowledged as queued with the agent still PROVISIONING and its
// name handed to Run; resuming it publishes the agent's records and
// appends the entry to a real log, the agent moves to ACTIVE, and the
// same bytes then answer the accepted entry, read back from the log,
// without appending again.
func TestSubmitIssuance(t *testing.T) {
	l := openLog(t)
	r, provider, store, _ := issuanceRegistry(t, l)
	ctx := context.Background()
	prepared, err := r.PreparedIssuance(ctx, recordFQDN)
	require.NoError(t, err)
	lr := entryLR(t, prepared)
	entry := countersign(t, lr, prepared, operationalProvider(t))

	submitting, err := r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	assert.Equal(t, registry.SubmissionQueued, submitting.State)
	assert.Equal(t, dnsidcrypto.EntryHash(entry), submitting.EntryHash)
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
	again, err := r.PreparedIssuance(ctx, recordFQDN)
	require.NoError(t, err, "the stream has no head while the ISSUANCE is journaled")
	assert.Equal(t, prepared, again)

	pending, err := registry.ResumeAcknowledged(ctx, r, recordFQDN)
	require.NoError(t, err)
	require.False(t, pending)
	result, err := r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err)
	assert.Equal(t, registry.SubmissionLogged, result.State)
	assert.Equal(t, dnsidcrypto.EntryHash(entry), result.EntryHash)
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
	require.NotNil(t, stored.Head)
	assert.Equal(t, uint64(0), stored.Head.Index, "the head is the ISSUANCE")
	assert.Equal(t, 1, provider.publishes, "the resume published the records")
	assert.Len(t, lookup(t, provider, "_dnsid."+recordFQDN), 1)

	bundle, err := l.ReadEntryBundle(ctx, 0, 1)
	require.NoError(t, err)
	assert.Equal(t, append(binary.BigEndian.AppendUint16(nil, uint16(len(entry))), entry...), bundle, "the entry is in the log as submitted")

	t.Run("prepared once logged", func(t *testing.T) {
		_, err := r.PreparedIssuance(ctx, recordFQDN)
		assert.ErrorIs(t, err, registry.ErrIssuanceLogged)
	})
	t.Run("submitted again", func(t *testing.T) {
		again, err := r.Submit(ctx, recordFQDN, entry)
		require.NoError(t, err)
		assert.Equal(t, result, again)
		assert.Equal(t, 1, provider.publishes, "nothing happened again")
		_, err = l.ReadEntryBundle(ctx, 0, 2)
		assert.Error(t, err, "the log still holds one entry")
	})
	t.Run("another entry after acceptance", func(t *testing.T) {
		_, err := activate(ctx, r, recordFQDN, []byte(`{}`))
		assert.ErrorIs(t, err, registry.ErrPreparationMismatch)
	})
	t.Run("after a revoke", func(t *testing.T) {
		_, err := r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		require.NoError(t, err)
		logged, err := l.Find(ctx, recordFQDN, 0, 0)
		require.NoError(t, err)
		require.Len(t, logged, 2)
		for name, sent := range map[string][]byte{"the ISSUANCE": entry, "the logged REVOCATION": logged[1].Entry} {
			_, err := r.Submit(ctx, recordFQDN, sent)
			var refused *registry.TransitionError
			require.ErrorAs(t, err, &refused, name)
			assert.Equal(t, dnsidlog.AgentStateRevoked, refused.From, name)
		}
	})
}

// TestActivateRefuses: each way a submission can be wrong is refused with
// its error, and nothing moves.
func TestActivateRefuses(t *testing.T) {
	ctx := context.Background()
	prepare := func(t *testing.T, l registry.TransparencyLog) (*registry.Registry, registry.Store, []byte, string) {
		t.Helper()
		r, _, store, _ := issuanceRegistry(t, l)
		prepared, err := r.PreparedIssuance(ctx, recordFQDN)
		require.NoError(t, err)
		lr := entryLR(t, prepared)
		return r, store, prepared, lr
	}
	stillProvisioning := func(t *testing.T, store registry.Store) {
		t.Helper()
		stored, err := store.GetAgent(ctx, recordFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, stored.State)
		assert.Nil(t, stored.Head)
	}

	t.Run("a timestamp changed without the entity's signature", func(t *testing.T) {
		r, store, prepared, lr := prepare(t, openLog(t))
		entry := countersign(t, lr, prepared, operationalProvider(t))
		var envelope map[string]any
		require.NoError(t, json.Unmarshal(entry, &envelope))
		envelope["ts"] = int64(envelope["ts"].(float64)) - 1
		tampered, err := json.Marshal(envelope)
		require.NoError(t, err)
		_, err = activate(ctx, r, recordFQDN, tampered)
		assert.ErrorIs(t, err, registry.ErrSignatureInvalid)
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
}

// TestCreateRefusesEntityKey: an agent cannot register the registry's
// entity key as its operational key, since no ISSUANCE entry can name
// one key twice.
func TestCreateRefusesEntityKey(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", Signer: fixtureSigner(t)})
	key, err := registry.ParseOperationalKey(testkeys.JWK(t, "ed25519-a"))
	require.NoError(t, err)
	_, err = r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrInvalidOperationalKey)
	assert.ErrorContains(t, err, "entity key")
}

// TestSubmitIssuanceWaitsForTheClaim: a first ISSUANCE submit while
// another call holds the agent waits for it and then journals, and the
// same bytes sent again while the agent is held answer without waiting.
func TestSubmitIssuanceWaitsForTheClaim(t *testing.T) {
	ctx := context.Background()
	r, _, _, entry := recovering(t, openLog(t), nil)
	release := registry.HoldAgent(r, recordFQDN)
	submitted := make(chan error)
	go func() {
		result, err := r.Submit(ctx, recordFQDN, entry)
		if err == nil && result.State != registry.SubmissionQueued {
			err = fmt.Errorf("state %s, want queued", result.State)
		}
		submitted <- err
	}()
	select {
	case err := <-submitted:
		t.Fatalf("the submit answered while the agent was held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	journaled, err := registry.Journaled(ctx, r, recordFQDN)
	require.NoError(t, err)
	assert.False(t, journaled, "nothing journaled while it waits")
	release()
	require.NoError(t, <-submitted)
	journaled, err = registry.Journaled(ctx, r, recordFQDN)
	require.NoError(t, err)
	assert.True(t, journaled)

	release = registry.HoldAgent(r, recordFQDN)
	defer release()
	result, err := r.Submit(ctx, recordFQDN, entry)
	require.NoError(t, err, "journaled bytes answer without the claim")
	assert.Equal(t, registry.SubmissionQueued, result.State)
}

// submittingSink submits each new agent's ISSUANCE from inside Emit.
type submittingSink struct {
	t    *testing.T
	r    *registry.Registry
	done chan error
}

func (s *submittingSink) Emit(ctx context.Context, e registry.Event) {
	if e.From != dnsidlog.AgentStatePending {
		return
	}
	prepared, err := s.r.PreparedIssuance(ctx, e.FQDN)
	if err == nil {
		bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_, err = s.r.Submit(bounded, e.FQDN, countersign(s.t, entryLR(s.t, prepared), prepared, operationalProvider(s.t)))
	}
	s.done <- err
}

// TestSubmitIssuanceFromTheCreatedSink: CREATED is emitted after the
// registration releases the name, so a sink can submit the ISSUANCE.
func TestSubmitIssuanceFromTheCreatedSink(t *testing.T) {
	sink := &submittingSink{t: t, done: make(chan error, 1)}
	sink.r = newRegistry(t, memoryStore(t), registry.Options{Entity: "example.test", ExternalURL: issuanceURL, TransparencyLog: openLog(t), Events: sink})
	key, _ := publicJWK(t)
	_, err := sink.r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.NoError(t, err)
	require.NoError(t, <-sink.done)
	journaled, err := registry.Journaled(context.Background(), sink.r, recordFQDN)
	require.NoError(t, err)
	assert.True(t, journaled)
}

// TestSubmitIssuanceFinishedWhileWaiting: a first submit that waits while
// another call journals and logs the ISSUANCE answers logged, from a log
// read made without the claim.
func TestSubmitIssuanceFinishedWhileWaiting(t *testing.T) {
	ctx := context.Background()
	r, _, store, entry := recovering(t, openLog(t), nil)
	release := registry.HoldAgent(r, recordFQDN)
	type answer struct {
		result *registry.Submission
		err    error
	}
	submitted := make(chan answer)
	go func() {
		result, err := r.Submit(ctx, recordFQDN, entry)
		submitted <- answer{result, err}
	}()
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, registry.IssueHeld(ctx, r, recordFQDN, entry))
	release()
	got := <-submitted
	require.NoError(t, got.err)
	assert.Equal(t, registry.SubmissionLogged, got.result.State)
	agent, err := store.GetAgent(ctx, recordFQDN)
	require.NoError(t, err)
	require.NotNil(t, agent.Head)
	assert.Equal(t, agent.Head.Index, got.result.Index)
}
