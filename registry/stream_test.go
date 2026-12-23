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
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/registry"
)

// The log the stream tests name: its prefix is the registry's external
// URL plus the log path.
const (
	issuanceURL    = "https://registry.example.test"
	issuancePrefix = issuanceURL + registry.LogPath
)

// openLog opens a real log on a temporary directory with its keys in
// memory, as the tessera tests do.
func openLog(t *testing.T) *tessera.Log {
	t.Helper()
	l, err := tessera.Open(context.Background(), tessera.Options{Dir: t.TempDir(), Prefix: issuancePrefix, Scope: "public"})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, l.Close(context.Background())) })
	return l
}

// logRegistry is a registry over a memory store with a fresh entity key,
// a recording provider and the given log, with one agent registered
// under the ed25519-a key.
func logRegistry(t *testing.T, l registry.TransparencyLog) (*registry.Registry, *recordingProvider, registry.Store, *registry.Agent) {
	t.Helper()
	provider := &recordingProvider{Provider: dnsmemory.New(0, "agents.example.test")}
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: issuanceURL, DNSProvider: provider, TransparencyLog: l})
	key, _ := publicJWK(t)
	agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.NoError(t, err)
	return r, provider, store, agent
}

// signedRecord signs the agent's record and parses it back the way a
// relying party does, checking that dnsid-go validates it for the agent.
func signedRecord(t *testing.T, r *registry.Registry, agent *registry.Agent) *dnsid.TXTRecord {
	t.Helper()
	value, err := r.SignedRecord(agent)
	require.NoError(t, err)
	rec, err := dnsid.ParseTXTRecord(value)
	require.NoError(t, err)
	require.NoError(t, rec.Validate(agent.FQDN), "dnsid-go accepts the record")
	return rec
}

// TestLogRefForms: the record's lr is the full reference to the agent's
// stream.
func TestLogRefForms(t *testing.T) {
	t.Run("with a log", func(t *testing.T) {
		r, _, _, agent := logRegistry(t, openLog(t))
		require.NotEmpty(t, agent.StreamID, "create assigns a stream")
		lr := r.Publication(agent).LogRef
		ref, err := c2sptlog.ParseReference(lr)
		require.NoError(t, err, "lr %q", lr)
		assert.Equal(t, c2sptlog.Reference{Scope: "public", LogPrefix: issuancePrefix, StreamID: agent.StreamID}, ref)
		assert.Equal(t, lr, signedRecord(t, r, agent).LogRef)
	})
	t.Run("two agents have two streams", func(t *testing.T) {
		r, _, _, first := logRegistry(t, openLog(t))
		key, _ := publicJWK(t)
		second, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "other.agents.example.test", OperationalKey: key})
		require.NoError(t, err)
		assert.NotEqual(t, first.StreamID, second.StreamID)
	})
}
