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

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// apexRegistry is a registry whose provider holds other.example.test, so
// that name is an agent at its apex, and the entity and
// registry.example.test as zones too, so only the reservation refuses
// them when the external URL names the latter.
func apexRegistry(t *testing.T, externalURL string) *registry.Registry {
	t.Helper()
	store, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	r, err := newWithDefaults(t, store, registry.Options{
		Zone:        "agents.example.test",
		Entity:      "example.test",
		ExternalURL: externalURL,
		DNSProvider: dnsmemory.New("agents.example.test", "other.example.test", "example.test", "registry.example.test"),
		Now:         func() time.Time { return t0 },
		Rand:        strings.NewReader(strings.Repeat("\xab", 1024)),
	})
	require.NoError(t, err)
	return r
}

// TestCreateAgentAtApex: a name that is itself a held zone registers at
// the apex when the external URL's host is an IP literal, its status
// says nothing is published before the submit, and its operational key
// document is served on that host; under an external URL whose host is a name the
// apex, the entity and that host are refused with their codes.
func TestCreateAgentAtApex(t *testing.T) {
	key := string(publicJWK(t))
	h := New(Deps{Authenticator: anonymous, Registry: apexRegistry(t, "https://192.0.2.10")})

	resp := create(t, h, `{"domain":"Other.Example.Test.","public_key":`+key+`}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var created generated.CreatedAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	assert.Equal(t, "other.example.test", created.Domain)
	assert.Equal(t, "https://other.example.test"+registry.OperationalKeyPath, created.PublicationConfig.KuUrl)

	status := getStatus(t, h, "other.example.test")
	defer status.Body.Close()
	require.Equal(t, http.StatusOK, status.StatusCode)
	var detail generated.AgentDetail
	require.NoError(t, json.NewDecoder(status.Body).Decode(&detail))
	assert.False(t, detail.DnsPublished)

	jwks, served, _ := fetchJWKS(t, h, "other.example.test")
	assert.Equal(t, http.StatusOK, jwks.StatusCode)
	assert.Equal(t, jwkMembers(t, publicJWK(t))["kid"], served.Kid(), "the key document is on the apex host")

	refused := New(Deps{Authenticator: anonymous, Registry: apexRegistry(t, "https://registry.example.test")})
	for _, tt := range []struct {
		name, domain, code, message string
	}{
		{"a name as the host", "other.example.test", "apex_needs_address", "needs the external URL's host to be an IP address"},
		{"the entity", "example.test", "domain_reserved", "is the entity"},
		{"the API's host", "registry.example.test", "domain_reserved", "is the host of the external URL"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := create(t, refused, `{"domain":"`+tt.domain+`","public_key":`+key+`}`)
			defer resp.Body.Close()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			body := decodeError(t, resp)
			assert.Equal(t, tt.code, body.Error)
			assert.Contains(t, body.Message, tt.message)
			status := getStatus(t, refused, tt.domain)
			status.Body.Close()
			assert.Equal(t, http.StatusNotFound, status.StatusCode, "nothing was stored")
		})
	}
	t.Run("a name under the apex", func(t *testing.T) {
		resp := create(t, refused, `{"domain":"bob.other.example.test","public_key":`+key+`}`)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)
	})
}
