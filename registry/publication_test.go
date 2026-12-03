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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	signermemory "github.com/dnsid-ai/server/components/signer/memory"
	"github.com/dnsid-ai/server/registry"
)

// TestPublication checks the derivation of the record's hosts: gi is
// the entity, ek on the entity's host, ku on the agent's name, su and lr
// on the external URL, which defaults to the zone.
func TestPublication(t *testing.T) {
	const fqdn = "abababababababab.agents.example.test"
	cases := map[string]struct {
		opts registry.Options
		want registry.Publication
	}{
		"entity equal to the zone": {
			registry.Options{Zone: "agents.example.test"},
			registry.Publication{
				GovernanceID:      "agents.example.test",
				EntityKeyURL:      "https://agents.example.test/.well-known/dnsid/entity.jwks",
				OperationalKeyURL: "https://" + fqdn + "/.well-known/jwks.json",
				StatusURL:         "https://agents.example.test/.well-known/dnsid/status/" + fqdn,
			},
		},
		"entity another name": {
			registry.Options{Zone: "agents.example.test", Entity: "Example.Test"},
			registry.Publication{
				GovernanceID:      "example.test",
				EntityKeyURL:      "https://example.test/.well-known/dnsid/entity.jwks",
				OperationalKeyURL: "https://" + fqdn + "/.well-known/jwks.json",
				StatusURL:         "https://agents.example.test/.well-known/dnsid/status/" + fqdn,
			},
		},
		"external URL set": {
			registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: "https://Registry.Example.Test/"},
			registry.Publication{
				GovernanceID:      "example.test",
				EntityKeyURL:      "https://example.test/.well-known/dnsid/entity.jwks",
				OperationalKeyURL: "https://" + fqdn + "/.well-known/jwks.json",
				StatusURL:         "https://registry.example.test/.well-known/dnsid/status/" + fqdn,
			},
		},
		"external URL with a port": {
			registry.Options{Zone: "agents.example.test", ExternalURL: "https://localhost:8443"},
			registry.Publication{
				GovernanceID:      "agents.example.test",
				EntityKeyURL:      "https://agents.example.test/.well-known/dnsid/entity.jwks",
				OperationalKeyURL: "https://" + fqdn + "/.well-known/jwks.json",
				StatusURL:         "https://localhost:8443/.well-known/dnsid/status/" + fqdn,
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRegistry(t, memoryStore(t), tc.opts)
			key, _ := publicJWK(t)
			agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
			require.NoError(t, err)
			require.Equal(t, fqdn, agent.FQDN)
			tc.want.LogRef = recordLR(agent)
			assert.Equal(t, tc.want, r.Publication(agent))
		})
	}
}

func TestPublicationCarriesCapabilitiesURL(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{})
	key, _ := publicJWK(t)
	agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key, CapabilitiesURL: "https://alice.example.test/caps"})
	require.NoError(t, err)
	assert.Equal(t, "https://alice.example.test/caps", r.Publication(agent).CapabilitiesURL)
}

// TestNewRefusesExternalURL checks that an external URL that is not an https
// origin fails New. http is refused because dnsid-go refuses a record
// whose su is not https.
func TestNewRefusesExternalURL(t *testing.T) {
	for _, raw := range []string{
		"registry.example.test",
		"ftp://registry.example.test",
		"http://registry.example.test",
		"http://localhost:8080",
		"https://",
		"https://user@registry.example.test",
		"https://registry.example.test/api",
		"https://registry.example.test?x=1",
		"https://registry.example.test#frag",
		"://bad",
	} {
		_, err := newWithDefaults(t, memoryStore(t), registry.Options{Zone: "agents.example.test", ExternalURL: raw})
		assert.ErrorContainsf(t, err, "external URL", "%q", raw)
	}
	r, err := newWithDefaults(t, memoryStore(t), registry.Options{Zone: "agents.example.test", ExternalURL: "https://registry.example.test/"})
	require.NoError(t, err)
	assert.Equal(t, "https://registry.example.test", r.ExternalURL(), "a trailing slash alone is dropped")
	r, err = newWithDefaults(t, memoryStore(t), registry.Options{Zone: "agents.example.test"})
	require.NoError(t, err)
	assert.Equal(t, "https://agents.example.test", r.ExternalURL(), "the default is the zone")
}

// TestNewSignerDefault checks that a registry built without a signer has
// a key of its own and one built with a signer serves that key.
func TestNewSignerDefault(t *testing.T) {
	r, err := newWithDefaults(t, memoryStore(t), registry.Options{Zone: "agents.example.test"})
	require.NoError(t, err)
	assert.False(t, r.EntityKey().IsZero())

	signer, err := signermemory.New()
	require.NoError(t, err)
	r, err = newWithDefaults(t, memoryStore(t), registry.Options{Zone: "agents.example.test", Signer: signer})
	require.NoError(t, err)
	assert.True(t, signer.PublicJWK().Equal(r.EntityKey()))
}
