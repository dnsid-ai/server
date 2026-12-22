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

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// TestAllowsCertificate: the certificate manager may request a certificate
// for an ACTIVE agent's name and for the fixed hosts, and nothing else.
func TestAllowsCertificate(t *testing.T) {
	ctx := context.Background()
	allows := func(t *testing.T, r *registry.Registry, name string) bool {
		t.Helper()
		ok, err := r.AllowsCertificate(ctx, name)
		require.NoError(t, err, name)
		return ok
	}

	t.Run("agents", func(t *testing.T) {
		store := memoryStore(t)
		r := newRegistry(t, store, registry.Options{Entity: "example.test", ExternalURL: "https://registry.example.test"})
		_, err := r.Create(ctx, registry.CreateRequest{FQDN: "alice.agents.example.test", OperationalKey: newKey(t)})
		require.NoError(t, err)
		assert.False(t, allows(t, r, "alice.agents.example.test"), "PROVISIONING")

		agent, err := store.GetAgent(ctx, "alice.agents.example.test")
		require.NoError(t, err)
		require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t1))
		require.NoError(t, store.UpdateAgent(ctx, agent))
		assert.True(t, allows(t, r, "alice.agents.example.test"), "ACTIVE")
		assert.True(t, allows(t, r, "Alice.Agents.Example.Test."), "the name is normalised")

		require.NoError(t, agent.Transition(dnsidlog.AgentStateRetired, t1))
		require.NoError(t, store.UpdateAgent(ctx, agent))
		assert.False(t, allows(t, r, "alice.agents.example.test"), "RETIRED")

		for _, name := range []string{"bob.agents.example.test", "agents.example.test", "not_a_name", "", "192.0.2.1"} {
			assert.False(t, allows(t, r, name), name)
		}
	})

	t.Run("the fixed hosts", func(t *testing.T) {
		r := newRegistry(t, memoryStore(t), registry.Options{Entity: "example.test", ExternalURL: "https://Registry.Example.Test:8443"})
		for _, name := range []string{"example.test", "registry.example.test", "REGISTRY.example.test."} {
			assert.True(t, allows(t, r, name), name)
		}
		byIP := newRegistry(t, memoryStore(t), registry.Options{Entity: "example.test", ExternalURL: "https://192.0.2.1"})
		assert.True(t, allows(t, byIP, "192.0.2.1"), "an IP literal, which a client reaches with no server name")
		assert.False(t, allows(t, byIP, "192.0.2.2"))
		byIPv6 := newRegistry(t, memoryStore(t), registry.Options{Entity: "example.test", ExternalURL: "https://[2001:db8::1]"})
		assert.True(t, allows(t, byIPv6, "2001:0db8:0::1"), "an IPv6 literal spelled another way")
		assert.False(t, allows(t, byIPv6, "2001:db8::2"))
		dotted := newRegistry(t, memoryStore(t), registry.Options{Entity: "example.test", ExternalURL: "https://registry.example.test."})
		assert.True(t, allows(t, dotted, "registry.example.test"), "an external URL whose host ends in a dot")
	})

	t.Run("store failure", func(t *testing.T) {
		store := newFaultyStore(t)
		r := newRegistry(t, store, registry.Options{})
		store.getFails.Store(1)
		_, err := r.AllowsCertificate(ctx, "alice.agents.example.test")
		require.ErrorIs(t, err, errStoreDown)
	})
}
