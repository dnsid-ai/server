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
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	signermemory "github.com/dnsid-ai/server/components/signer/memory"
	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

// rawJWK is the operational key fixture as dnsid-go sends it, and the
// public key it holds.
func rawJWK(t *testing.T) (json.RawMessage, string) {
	t.Helper()
	return testkeys.JWK(t, "ed25519-a"), testkeys.Thumbprint(t, "ed25519-a")
}

// namedKey is the testkeys key name parsed, as a CreateRequest carries it.
func namedKey(t *testing.T, name string) registry.OperationalKey {
	t.Helper()
	key, err := registry.ParseOperationalKey(testkeys.JWK(t, name))
	require.NoError(t, err)
	return key
}

// publicJWK is rawJWK parsed, as a CreateRequest carries it.
func publicJWK(t *testing.T) (registry.OperationalKey, string) {
	t.Helper()
	raw, thumb := rawJWK(t)
	key, err := registry.ParseOperationalKey(raw)
	require.NoError(t, err)
	return key, thumb
}

func memoryStore(t *testing.T) *sqlite.Store {
	t.Helper()
	s, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// newWithDefaults is registry.New with a memory signer, a memory provider
// holding only the zone and a log on a temporary directory for whichever
// of the three opts leaves out.
func newWithDefaults(t *testing.T, store registry.Store, opts registry.Options) (*registry.Registry, error) {
	t.Helper()
	if opts.Signer == nil {
		s, err := signermemory.New()
		if err != nil {
			return nil, err
		}
		opts.Signer = s
	}
	if opts.DNSProvider == nil {
		opts.DNSProvider = dnsmemory.New(0, opts.Zone)
	}
	if opts.TransparencyLog == nil {
		opts.TransparencyLog = openLog(t)
	}
	return registry.New(store, opts)
}

func newRegistry(t *testing.T, store registry.Store, opts registry.Options) *registry.Registry {
	t.Helper()
	if opts.Zone == "" {
		opts.Zone = "agents.example.test"
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return t0 }
	}
	r, err := newWithDefaults(t, store, opts)
	require.NoError(t, err)
	return r
}

func TestNew(t *testing.T) {
	store := memoryStore(t)
	r, err := newWithDefaults(t, store, registry.Options{Zone: "Agents.Example.Test."})
	require.NoError(t, err)
	assert.Equal(t, "agents.example.test", r.Zone(), "the zone is normalised")
	assert.Equal(t, "agents.example.test", r.Entity(), "the entity defaults to the zone")

	r, err = newWithDefaults(t, store, registry.Options{Zone: "agents.example.test", Entity: "Example.Test"})
	require.NoError(t, err)
	assert.Equal(t, "example.test", r.Entity())

	_, err = newWithDefaults(t, store, registry.Options{})
	assert.ErrorContains(t, err, "zone is required")
	_, err = newWithDefaults(t, store, registry.Options{Zone: "not a zone"})
	assert.ErrorContains(t, err, "zone")
	_, err = newWithDefaults(t, store, registry.Options{Zone: "agents.example.test", Entity: "not an entity"})
	assert.ErrorContains(t, err, "entity")
	_, err = newWithDefaults(t, nil, registry.Options{Zone: "agents.example.test"})
	assert.ErrorContains(t, err, "store is required")
	_, err = registry.New(store, registry.Options{Zone: "agents.example.test", DNSProvider: dnsmemory.New(0, "agents.example.test")})
	assert.ErrorContains(t, err, "signer is required")
	signer, err := signermemory.New()
	require.NoError(t, err)
	_, err = registry.New(store, registry.Options{Zone: "agents.example.test", Signer: signer})
	assert.ErrorContains(t, err, "DNS provider is required")
	_, err = registry.New(store, registry.Options{Zone: "agents.example.test", Signer: signer, DNSProvider: dnsmemory.New(0, "agents.example.test")})
	assert.ErrorContains(t, err, "transparency log is required")
}

// TestCreate is the create path: the agent is stored in PROVISIONING with
// its key under the name asked for.
func TestCreate(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, thumb := publicJWK(t)

	agent, err := r.Create(context.Background(), registry.CreateRequest{
		FQDN:            recordFQDN,
		DisplayName:     "Alice's agent",
		CapabilitiesURL: "https://alice.example.test/capabilities",
		OperationalKey:  key,
	})
	require.NoError(t, err)
	assert.Equal(t, recordFQDN, agent.FQDN)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
	assert.WithinDuration(t, t0, agent.LastTransitionAt, 0)
	assert.Equal(t, "Alice's agent", agent.DisplayName)
	assert.Equal(t, "https://alice.example.test/capabilities", agent.CapabilitiesURL)
	assert.Equal(t, thumb, agent.OperationalKey.Thumbprint(), "the stored key is the one sent")

	stored, err := store.GetAgent(context.Background(), agent.FQDN)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, stored.State, "the store holds the agent in PROVISIONING")
	assert.WithinDuration(t, t0, stored.CreatedAt, 0)
	assert.True(t, stored.OperationalKey.Equal(key), "the store holds the key as accepted")

	// A name is required: there is no assigned one.
	_, err = r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)
}

func TestCreateWithDomain(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)

	agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "Alice.Agents.Example.Test.", OperationalKey: key})
	require.NoError(t, err)
	assert.Equal(t, "alice.agents.example.test", agent.FQDN, "the requested domain is normalised")

	agent, err = r.Create(context.Background(), registry.CreateRequest{FQDN: "deep.er.agents.example.test", OperationalKey: key})
	require.NoError(t, err)
	assert.Equal(t, "deep.er.agents.example.test", agent.FQDN, "a name more than one label below the zone is accepted")

	_, err = r.Create(context.Background(), registry.CreateRequest{FQDN: "alice.agents.example.test", OperationalKey: namedKey(t, "ed25519-b")})
	assert.ErrorIs(t, err, registry.ErrAgentExists, "the same name again with another key")

	for _, domain := range []string{"alice.example.test", "alice.agents.example.test.evil.test", "agents.example.test.evil.test"} {
		_, err = r.Create(context.Background(), registry.CreateRequest{FQDN: domain, OperationalKey: key})
		assert.ErrorIsf(t, err, registry.ErrDomainOutsideZone, "Create(%q)", domain)
	}
	// The zone's own name would be an agent at the apex, but here the zone
	// is also the entity and the external URL's host, both reserved.
	_, err = r.Create(context.Background(), registry.CreateRequest{FQDN: "Agents.Example.Test.", OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrDomainReserved)
	for _, domain := range []string{"not a name", "-bad.agents.example.test", strings.Repeat("a", 64) + ".agents.example.test"} {
		_, err = r.Create(context.Background(), registry.CreateRequest{FQDN: domain, OperationalKey: key})
		assert.ErrorIsf(t, err, registry.ErrInvalidDomain, "Create(%q)", domain)
	}

	all, err := store.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Len(t, all, 2, "nothing was stored for a refused request")
}

// TestCreateSetsZone checks that the agent records the zone it was
// registered under: the configured zone, normalised, and the store holds
// it. With no provider given the registry holds only the configured zone.
func TestCreateSetsZone(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{Zone: "Agents.Example.Test."})
	key, _ := publicJWK(t)

	child, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.NoError(t, err)
	assert.Equal(t, "agents.example.test", child.Zone)
	requested, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "deep.er.agents.example.test", OperationalKey: key})
	require.NoError(t, err)
	assert.Equal(t, "agents.example.test", requested.Zone, "the zone is the one held, not the name's parent")

	for _, fqdn := range []string{child.FQDN, requested.FQDN} {
		stored, err := store.GetAgent(context.Background(), fqdn)
		require.NoError(t, err)
		assert.Equalf(t, "agents.example.test", stored.Zone, "the store holds the zone of %s", fqdn)
	}
}

func TestCreateRefusesBadKeys(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	okp, _ := rawJWK(t)
	wrongAlg := strings.Replace(string(okp), `"alg":"EdDSA"`, `"alg":"ES256"`, 1)
	require.NotEqual(t, string(okp), wrongAlg, "the fixture carries alg")

	cases := map[string]json.RawMessage{
		"missing":        nil,
		"empty":          json.RawMessage(``),
		"not json":       json.RawMessage(`nope`),
		"not a jwk":      json.RawMessage(`{"hello":"world"}`),
		"private key":    testkeys.JWK(t, "ed25519-a-private"),
		"wrong alg":      json.RawMessage(wrongAlg),
		"EC wrong alg":   testkeys.Set(t, testkeys.JWK(t, "p256-a"), "alg", "EdDSA"),
		"P-384":          testkeys.JWK(t, "p384"),
		"off the curve":  testkeys.JWK(t, "p256-offcurve"),
		"private ES256":  testkeys.JWK(t, "p256-a-private"),
		"wrong curve":    testkeys.JWK(t, "x25519"),
		"symmetric":      json.RawMessage(`{"kty":"oct","k":"AAAA"}`),
		"short x":        json.RawMessage(`{"kty":"OKP","crv":"Ed25519","x":"AAAA"}`),
		"x not base64":   json.RawMessage(`{"kty":"OKP","crv":"Ed25519","x":"!!!"}`),
		"a set, not key": json.RawMessage(`{"keys":[` + string(okp) + `]}`),
		"small order":    testkeys.JWK(t, "ed25519-identity"),
		"non-canonical":  testkeys.JWK(t, "ed25519-noncanonical"),
		// A key declared for something other than verifying signatures.
		"use enc":           json.RawMessage(withMember(okp, `"use":"enc"`)),
		"use unknown":       json.RawMessage(withMember(okp, `"use":"whatever"`)),
		"key_ops sign only": json.RawMessage(withMember(okp, `"key_ops":["sign"]`)),
		"key_ops encrypt":   json.RawMessage(withMember(okp, `"key_ops":["encrypt","decrypt"]`)),
		"key_ops empty":     json.RawMessage(withMember(okp, `"key_ops":[]`)),
	}
	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			parsed, err := registry.ParseOperationalKey(key)
			assert.ErrorIs(t, err, registry.ErrInvalidOperationalKey)
			assert.True(t, parsed.IsZero(), "a refused key is the zero value")
		})
	}
	// The zero value, which is all a refused key leaves, is no key.
	_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN})
	assert.ErrorIs(t, err, registry.ErrInvalidOperationalKey)
	all, err := store.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Empty(t, all, "nothing was stored for a refused key")
}

// TestCreateChecksCapabilitiesURL: the URL goes into the signed record,
// so it is refused at registration when the record could not carry it
// or a verifier would not fetch it. Empty is fine.
func TestCreateChecksCapabilitiesURL(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)

	for i, ok := range []string{
		"",
		"https://alice.example.test/caps",
		"https://alice.example.test/caps?v=2&format=json",
		"https://alice.example.test:8443/.well-known/agent.json",
		"https://xn--bcher-kva.example/caps",
	} {
		// Each under its own name: the fixed randomness assigns one name.
		domain := strings.Repeat("a", i+1) + ".agents.example.test"
		agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: domain, OperationalKey: key, CapabilitiesURL: ok})
		if assert.NoErrorf(t, err, "CapabilitiesURL %q", ok) {
			assert.Equal(t, ok, agent.CapabilitiesURL, "stored as sent")
		}
	}
	for name, bad := range map[string]string{
		"http":         "http://alice.example.test/caps",
		"relative":     "/caps",
		"no host":      "https:///caps",
		"scheme only":  "https:",
		"userinfo":     "https://user:pw@alice.example.test/caps",
		"fragment":     "https://alice.example.test/caps#section",
		"space":        "https://alice.example.test/my caps",
		"semicolon":    "https://alice.example.test/caps;v=2",
		"non-ascii":    "https://alice.example.test/bücher",
		"control byte": "https://alice.example.test/caps\n",
		"not a url":    "https://alice.example.test/%zz",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key, CapabilitiesURL: bad})
			assert.ErrorIs(t, err, registry.ErrInvalidCapabilitiesURL)
		})
	}
	all, err := store.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Len(t, all, 5, "only the accepted URLs were stored")
}

// withMember returns the JWK with the given member replacing any use and
// key_ops it carries.
func withMember(key json.RawMessage, member string) string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(key, &m); err != nil {
		panic(err)
	}
	delete(m, "use")
	delete(m, "key_ops")
	out, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(out[:len(out)-1]) + "," + member + "}"
}

// TestParseOperationalKeyUsage: use and key_ops can be absent, and when
// present must name signature verification.
func TestParseOperationalKeyUsage(t *testing.T) {
	okp, thumb := rawJWK(t)
	for name, member := range map[string]string{
		"use sig":             `"use":"sig"`,
		"key_ops verify":      `"key_ops":["verify"]`,
		"key_ops verify+sign": `"key_ops":["sign","verify"]`,
		"key_ops unknown op":  `"key_ops":["verify","launch"]`,
		"both":                `"use":"sig","key_ops":["verify"]`,
	} {
		t.Run(name, func(t *testing.T) {
			key, err := registry.ParseOperationalKey(json.RawMessage(withMember(okp, member)))
			require.NoError(t, err)
			assert.Equal(t, thumb, key.Thumbprint())
		})
	}
}

// TestCreateAcceptsMinimalKey checks that a bare public JWK, with no kid,
// alg or use, is enough: those are the sender's choice, and the registry
// names a key the sender did not.
func TestCreateAcceptsMinimalKey(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{})
	minimal, err := registry.ParseOperationalKey(testkeys.JWK(t, "ed25519-bare"))
	require.NoError(t, err)
	thumb := testkeys.Thumbprint(t, "ed25519-bare")
	assert.NotEmpty(t, minimal.KID(), "a key sent without a kid is given one")
	agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: minimal})
	require.NoError(t, err)
	assert.Equal(t, thumb, agent.OperationalKey.Thumbprint())
	assert.Equal(t, minimal.KID(), agent.OperationalKey.KID())
}

func TestCreateHonoursContext(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := r.Create(ctx, registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	assert.ErrorIs(t, err, context.Canceled)
	all, err := store.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Empty(t, all)
}

// TestCreateUsesSystemDefaults runs with no clock given: the times are
// now, in UTC and whole seconds.
func TestCreateUsesSystemDefaults(t *testing.T) {
	store := memoryStore(t)
	r, err := newWithDefaults(t, store, registry.Options{Zone: "agents.example.test"})
	require.NoError(t, err)
	key, _ := publicJWK(t)
	before := time.Now().Truncate(time.Second)
	a, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.NoError(t, err)
	assert.False(t, a.LastTransitionAt.Before(before))
	assert.Equal(t, time.UTC, a.CreatedAt.Location())
	assert.Zero(t, a.CreatedAt.Nanosecond(), "whole seconds")
}

// countingProvider wraps a memory provider and records every HasZone call,
// so a test can see which zones the walk asked about and how often.
type countingProvider struct {
	*dnsmemory.Provider
	mu    sync.Mutex
	asked []string
}

func (p *countingProvider) HasZone(ctx context.Context, zone string) (bool, error) {
	p.mu.Lock()
	p.asked = append(p.asked, zone)
	p.mu.Unlock()
	return p.Provider.HasZone(ctx, zone)
}

func (p *countingProvider) calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.asked)
}

// TestCreateZoneWalk: the DNS provider says which zones exist. A requested
// name and then its parents are asked longest first, and the first the
// provider holds is the agent's zone, so a held name is an agent at its
// own apex.
func TestCreateZoneWalk(t *testing.T) {
	store := memoryStore(t)
	provider := &countingProvider{Provider: dnsmemory.New(0, "agents.example.test", "er.agents.example.test", "other.example.test")}
	// An IP literal as the external URL's host, so an apex gets an A record.
	r := newRegistry(t, store, registry.Options{ExternalURL: "https://192.0.2.1", DNSProvider: provider})
	key, _ := publicJWK(t)

	cases := []struct {
		domain, zone string
	}{
		{"alice.agents.example.test", "agents.example.test"},
		{"deep.er.agents.example.test", "er.agents.example.test"},
		{"er.agents.example.test", "er.agents.example.test"},
		{"Bob.Other.Example.Test.", "other.example.test"},
		{"deep.below.other.example.test", "other.example.test"},
		{"Other.Example.Test.", "other.example.test"},
	}
	for _, tc := range cases {
		agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: tc.domain, OperationalKey: key})
		require.NoErrorf(t, err, "Create(%q)", tc.domain)
		assert.Equalf(t, tc.zone, agent.Zone, "zone of %q", tc.domain)
		stored, err := store.GetAgent(context.Background(), agent.FQDN)
		require.NoError(t, err)
		assert.Equal(t, tc.zone, stored.Zone, "the store holds the zone")
	}
	apex, err := store.GetAgent(context.Background(), "er.agents.example.test")
	require.NoError(t, err)
	assert.Equal(t, apex.FQDN, apex.Zone, "an agent at the apex has its zone as its name, though the parent is held too")

	for _, domain := range []string{"alice.example.test", "agent.test", "alice.agents.example.test.evil.test"} {
		_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: domain, OperationalKey: key})
		assert.ErrorIsf(t, err, registry.ErrDomainOutsideZone, "Create(%q)", domain)
	}
	_, err = r.Create(context.Background(), registry.CreateRequest{FQDN: "agents.example.test", OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrDomainReserved, "the default zone is the entity here")
}

// TestCreateRefusesReservedNames: the entity and the external URL's
// host are never agents, whether or not a zone covers them, since the
// entity key document and the API are served on those hosts; a name
// under either is an ordinary agent.
func TestCreateRefusesReservedNames(t *testing.T) {
	store := memoryStore(t)
	provider := dnsmemory.New(0, "agents.example.test", "example.test", "registry.example.test")
	r := newRegistry(t, store, registry.Options{Entity: "Example.Test.", ExternalURL: "https://Registry.Example.Test:8443/", DNSProvider: provider})
	key, _ := publicJWK(t)

	for domain, why := range map[string]string{"example.test": "entity", "Registry.Example.Test.": "external URL"} {
		_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: domain, OperationalKey: key})
		assert.ErrorIsf(t, err, registry.ErrDomainReserved, "Create(%q)", domain)
		assert.ErrorContains(t, err, why)
	}
	all, err := store.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Empty(t, all, "a reserved name stores nothing")

	agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "agent.registry.example.test", OperationalKey: key})
	require.NoError(t, err)
	assert.Equal(t, "registry.example.test", agent.Zone, "a name under the reserved host is an agent")

	t.Run("the external URL's host is an IP literal", func(t *testing.T) {
		r := newRegistry(t, memoryStore(t), registry.Options{Entity: "example.test", ExternalURL: "https://192.0.2.1", DNSProvider: provider})
		agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "registry.example.test", OperationalKey: key})
		require.NoError(t, err)
		assert.Equal(t, agent.FQDN, agent.Zone, "nothing is reserved for an address")
	})
}

// TestCreateZoneWalkReachesTheTopLevel: every parent down to the last
// label is asked, with no list of public suffixes, so a provider holding
// test makes agent.example.test a name and one holding nothing above
// example.co.uk is asked about co.uk and uk before the name is refused.
func TestCreateZoneWalkReachesTheTopLevel(t *testing.T) {
	provider := &countingProvider{Provider: dnsmemory.New(0, "test")}
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "test", DNSProvider: provider})
	key, _ := publicJWK(t)

	_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "agent.example.co.uk", OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrDomainOutsideZone)
	assert.Equal(t, []string{"agent.example.co.uk", "example.co.uk", "co.uk", "uk"}, provider.calls(), "the name itself first, then its parents down to the top-level label")

	agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "agent.example.test", OperationalKey: key})
	require.NoError(t, err)
	assert.Equal(t, "test", agent.Zone)
}

// TestCreateCachesZoneAnswers: the provider's answers are kept for a
// short time, positive and negative, so a second create under the same
// zone asks nothing until the entry expires.
func TestCreateCachesZoneAnswers(t *testing.T) {
	provider := &countingProvider{Provider: dnsmemory.New(0, "agents.example.test", "other.example.test")}
	r := newRegistry(t, memoryStore(t), registry.Options{DNSProvider: provider})
	key, _ := publicJWK(t)

	_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "a.deep.other.example.test", OperationalKey: key})
	require.NoError(t, err)
	assert.Equal(t, []string{"a.deep.other.example.test", "deep.other.example.test", "other.example.test"}, provider.calls())
	_, err = r.Create(context.Background(), registry.CreateRequest{FQDN: "b.deep.other.example.test", OperationalKey: key})
	require.NoError(t, err)
	assert.Len(t, provider.calls(), 4, "the name itself is new, its parents came from the cache")

	_, err = r.Create(context.Background(), registry.CreateRequest{FQDN: "agent.example.test", OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrDomainOutsideZone)
	_, err = r.Create(context.Background(), registry.CreateRequest{FQDN: "agent.example.test", OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrDomainOutsideZone)
	assert.Equal(t, []string{"a.deep.other.example.test", "deep.other.example.test", "other.example.test", "b.deep.other.example.test", "agent.example.test", "example.test", "test"}, provider.calls(), "a negative answer is cached too")

	t.Run("the TTL is a setting", func(t *testing.T) {
		// Under a millisecond an entry is gone by the next lookup, so the
		// same refusal twice walks the provider twice.
		provider := &countingProvider{Provider: dnsmemory.New(0, "agents.example.test")}
		r := newRegistry(t, memoryStore(t), registry.Options{DNSProvider: provider, ZoneCacheTTL: time.Nanosecond})
		for range 2 {
			_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "agent.other.example.test", OperationalKey: key})
			assert.ErrorIs(t, err, registry.ErrDomainOutsideZone)
		}
		assert.Len(t, provider.calls(), 8, "an expired entry is asked again")

		_, err := newWithDefaults(t, memoryStore(t), registry.Options{Zone: "test", ZoneCacheTTL: -time.Second})
		assert.ErrorContains(t, err, "negative")
	})
}

// failingProvider answers every HasZone with an error.
type failingProvider struct{ registry.DNSProvider }

func (failingProvider) HasZone(context.Context, string) (bool, error) {
	return false, errors.New("provider down")
}

func TestCreateReportsProviderFailure(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{DNSProvider: failingProvider{}})
	key, _ := publicJWK(t)
	_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "alice.agents.example.test", OperationalKey: key})
	require.ErrorContains(t, err, "provider down")
	assert.NotErrorIs(t, err, registry.ErrDomainOutsideZone)
	all, err := store.ListAgents(context.Background(), registry.ListQuery{})
	require.NoError(t, err)
	assert.Empty(t, all)
}

// reuseKey is the ed25519-c fixture, the key a registration of a reused
// name carries, and the provider that countersigns with it.
func reuseKey(t *testing.T) (registry.OperationalKey, dnsid.KeyProvider) {
	t.Helper()
	key, err := registry.ParseOperationalKey(testkeys.JWK(t, "ed25519-c"))
	require.NoError(t, err)
	return key, keyProvider(t, "ed25519-c-private")
}

// reregister registers recordFQDN again with reuseKey a second after the
// last registration, and returns the new agent with its countersigned
// ISSUANCE entry.
func (s *revoking) reregister(t *testing.T) (*registry.Agent, []byte, error) {
	t.Helper()
	s.elapsed.Add(int64(time.Second))
	key, kp := reuseKey(t)
	status, prepared, _, err := s.r.CreateAndPrepare(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	if err != nil {
		return nil, nil, err
	}
	return status.Agent, countersign(t, entryLR(t, prepared), prepared, kp), nil
}

// TestCreateReusesEndedName: a name whose agent was revoked or retired, with its entries written, registers again as a new agent on a
// fresh stream, which every lookup by name answers with; the new agent
// activates and publishes its records, and the ended agent's row stays.
func TestCreateReusesEndedName(t *testing.T) {
	ctx := context.Background()
	for name, end := range map[string]func(t *testing.T, s *revoking){
		"revoked": func(t *testing.T, s *revoking) {
			s.activate(t)
			answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
			_, pending := answered(t, s.r, answer)
			require.NoError(t, err)
			require.False(t, pending)
		},
		"retired": func(t *testing.T, s *revoking) {
			s.activate(t)
			answer, err := s.r.Retire(ctx, recordFQDN, "")
			_, pending := answered(t, s.r, answer)
			require.NoError(t, err)
			require.False(t, pending)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newRevoking(t, openLog(t), nil)
			end(t, s)
			old := s.agent(t)

			agent, entry, err := s.reregister(t)
			require.NoError(t, err)
			assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
			assert.NotEqual(t, old.StreamID, agent.StreamID, "a fresh stream")
			assert.Nil(t, agent.Head)
			got, err := s.r.Get(ctx, recordFQDN)
			require.NoError(t, err)
			assert.Equal(t, agent.StreamID, got.StreamID, "a lookup by name finds the new agent")
			status, err := s.r.Status(ctx, recordFQDN)
			require.NoError(t, err)
			assert.Equal(t, agent.StreamID, status.Agent.StreamID)
			assert.Nil(t, status.Head)
			assert.Empty(t, status.Pending)
			assert.Equal(t, registry.EventCreated, s.sink.types()[len(s.sink.types())-1])

			_, err = activate(ctx, s.r, recordFQDN, entry)
			require.NoError(t, err)
			assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
			assert.NotEmpty(t, lookup(t, s.provider, "_dnsid."+recordFQDN), "the new agent's records are published")

			// The ended agent's row is still there to update, apart from the new one.
			require.NoError(t, s.store.UpdateAgent(ctx, old))
			assert.Equal(t, agent.StreamID, s.agent(t).StreamID)
			assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
		})
	}
}

// TestCreateRefusesTakenName: a live agent holds its name, and an ended
// one holds it while its closing entry is in the journal, freeing it once
// the resume pending process writes the entry.
func TestCreateRefusesTakenName(t *testing.T) {
	ctx := context.Background()
	t.Run("live", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		_, _, err := s.reregister(t)
		require.ErrorIs(t, err, registry.ErrAgentExists, "PROVISIONING")
		s.activate(t)
		_, _, err = s.reregister(t)
		require.ErrorIs(t, err, registry.ErrAgentExists, "ACTIVE")
		assert.Equal(t, dnsidlog.AgentStateActive, s.agent(t).State)
	})
	t.Run("ended with its entry pending", func(t *testing.T) {
		l := &faultyLog{Log: openLog(t)}
		s := newRevoking(t, l, nil)
		s.activate(t)
		l.appendErr = errors.New("the log refuses the entry")
		answer, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
		_, pending := answered(t, s.r, answer)
		require.NoError(t, err)
		require.True(t, pending)

		_, _, err = s.reregister(t)
		require.ErrorIs(t, err, registry.ErrAgentExists)
		assert.ErrorContains(t, err, "REVOCATION entry")
		assert.Equal(t, dnsidlog.AgentStateRevoked, s.agent(t).State)

		left, err := s.r.ResumePending(ctx)
		require.NoError(t, err)
		require.Empty(t, left)
		agent, _, err := s.reregister(t)
		require.NoError(t, err, "the name frees once the entry is written")
		assert.Equal(t, agent.StreamID, s.agent(t).StreamID)
	})
}

// TestCreateCarriesExtensionMember checks that the ISSUANCE keeps a JWK extension.
func TestCreateCarriesExtensionMember(t *testing.T) {
	ctx := context.Background()
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", TransparencyLog: openLog(t)})
	raw, _ := rawJWK(t)
	key, err := registry.ParseOperationalKey(json.RawMessage(withMember(raw, `"foo":1.5`)))
	require.NoError(t, err)
	_, prepared, _, err := r.CreateAndPrepare(ctx, registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.NoError(t, err)
	var entry struct {
		Key map[string]json.RawMessage `json:"ku"`
	}
	require.NoError(t, json.Unmarshal(prepared, &entry))
	assert.Equal(t, json.RawMessage("1.5"), entry.Key["foo"])
	stored, err := r.Get(ctx, recordFQDN)
	require.NoError(t, err)
	assert.True(t, stored.OperationalKey.Equal(key))
}

// TestCreateRejectsOversizedIssuance checks that valid JWK metadata can exceed the entry limit.
func TestCreateRejectsOversizedIssuance(t *testing.T) {
	ctx := context.Background()
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", TransparencyLog: openLog(t)})
	raw, _ := rawJWK(t)
	key, err := registry.ParseOperationalKey(json.RawMessage(withMember(raw, `"padding":"`+strings.Repeat("x", 1<<16)+`"`)))
	require.NoError(t, err, "the JWK is valid before the entry is built")
	_, _, _, err = r.CreateAndPrepare(ctx, registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.ErrorIs(t, err, registry.ErrInvalidOperationalKey)
	assert.ErrorContains(t, err, "entry must be between 1 and 65535 bytes")
	_, err = r.Get(ctx, recordFQDN)
	require.ErrorIs(t, err, registry.ErrAgentNotFound, "nothing is stored")

	key, _ = publicJWK(t)
	_, _, _, err = r.CreateAndPrepare(ctx, registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.NoError(t, err, "the name is free after the refused registration")
}

// TestCreateStoresNothingOnFailure: a registration whose ISSUANCE entry
// cannot be built stores nothing, so the name registers once the cause is gone.
func TestCreateStoresNothingOnFailure(t *testing.T) {
	ctx := context.Background()
	good := 1 // New checks the signer
	signer := failingSigner{EntitySigner: fileSigner(t, "ed25519-c-private"), good: &good, err: errors.New("key service unreachable")}
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", Signer: signer, TransparencyLog: openLog(t)})
	good = 0
	key, _ := publicJWK(t)
	_, _, _, err := r.CreateAndPrepare(ctx, registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.ErrorContains(t, err, "key service unreachable")
	assert.NotErrorIs(t, err, registry.ErrInvalidOperationalKey)
	_, err = r.Get(ctx, recordFQDN)
	require.ErrorIs(t, err, registry.ErrAgentNotFound, "nothing is stored")

	good = 1
	_, _, _, err = r.CreateAndPrepare(ctx, registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.NoError(t, err)
}

// TestCreateRacesARevoke: a revoke of the live agent that starts between a
// registration's journal read and its store write waits for the
// registration, which finds the name taken, so the new registration never
// lands beside the REVOCATION still in the journal.
func TestCreateRacesARevoke(t *testing.T) {
	ctx := context.Background()
	j := &straddlingJournal{Journal: registry.NewMemoryJournal()}
	l := &faultyLog{Log: openLog(t)}
	s := newRevoking(t, l, j)
	s.activate(t)
	old := s.agent(t)
	l.appendErr = errors.New("the log refuses the entry")

	revoked := make(chan error, 1)
	revoke := func() {
		done := make(chan struct{})
		go func() {
			_, err := s.r.Revoke(ctx, recordFQDN, "", "keyCompromise")
			revoked <- err
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond): // waiting for the claim
		}
	}
	j.after.Store(&revoke)
	_, _, err := s.reregister(t)
	require.ErrorIs(t, err, registry.ErrAgentExists)
	require.NoError(t, <-revoked)

	agent := s.agent(t)
	assert.Equal(t, old.StreamID, agent.StreamID, "the name is the revoked agent's")
	assert.Equal(t, dnsidlog.AgentStateRevoked, agent.State)
	assert.Equal(t, []dnsidlog.LogEventType{dnsidlog.LogEventRevocation}, queueTypes(t, j))
}

// TestCreateReplay: the same registration sent again before its ISSUANCE
// is submitted answers the stored agent and the first answer's entry,
// stores nothing and emits nothing. Other fields, another key JWK or a
// submitted ISSUANCE make it ErrAgentExists, and a cancel frees the name.
func TestCreateReplay(t *testing.T) {
	ctx := context.Background()
	key, _ := publicJWK(t)
	same := registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key}

	t.Run("replayed", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		first, err := s.r.PreparedIssuance(ctx, recordFQDN)
		require.NoError(t, err)
		before := s.agent(t)
		s.elapsed.Store(int64(time.Hour))

		status, entry, created, err := s.r.CreateAndPrepare(ctx, same)
		require.NoError(t, err)
		assert.False(t, created)
		assert.Equal(t, before, status.Agent, "the stored agent")
		assert.Equal(t, first, entry, "the first answer's bytes, timestamped at the registration")
		agent, err := s.r.Create(ctx, same)
		require.NoError(t, err)
		assert.Equal(t, before, agent)

		all, err := s.store.ListAgents(ctx, registry.ListQuery{})
		require.NoError(t, err)
		assert.Len(t, all, 1, "nothing stored")
		assert.Equal(t, []registry.EventType{registry.EventCreated}, s.sink.types(), "a replay emits nothing")
	})
	t.Run("other fields", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		otherKID, err := registry.ParseOperationalKey(json.RawMessage(strings.Replace(string(testkeys.JWK(t, "ed25519-a")), `"kid":"NIV8`, `"kid":"XIV8`, 1)))
		require.NoError(t, err)
		require.Equal(t, key.Thumbprint(), otherKID.Thumbprint(), "the same point")
		for name, req := range map[string]registry.CreateRequest{
			"display name":     {FQDN: recordFQDN, OperationalKey: key, DisplayName: "other"},
			"capabilities URL": {FQDN: recordFQDN, OperationalKey: key, CapabilitiesURL: "https://alice.example.test/caps"},
			"another kid":      {FQDN: recordFQDN, OperationalKey: otherKID},
			"another key":      {FQDN: recordFQDN, OperationalKey: namedKey(t, "ed25519-b")},
		} {
			_, _, _, err := s.r.CreateAndPrepare(ctx, req)
			assert.ErrorIsf(t, err, registry.ErrAgentExists, "with %s", name)
		}
	})
	t.Run("submitted", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		result, err := s.r.Submit(ctx, recordFQDN, s.entry)
		require.NoError(t, err)
		require.Equal(t, registry.SubmissionQueued, result.State)
		_, _, _, err = s.r.CreateAndPrepare(ctx, same)
		assert.ErrorIs(t, err, registry.ErrAgentExists, "the ISSUANCE is journaled")

		s = newRevoking(t, openLog(t), nil)
		s.activate(t)
		_, _, _, err = s.r.CreateAndPrepare(ctx, same)
		assert.ErrorIs(t, err, registry.ErrAgentExists, "the agent is ACTIVE")
	})
	t.Run("cancelled", func(t *testing.T) {
		s := newRevoking(t, openLog(t), nil)
		before := s.agent(t)
		_, err := s.r.Cancel(ctx, recordFQDN, "")
		require.NoError(t, err)
		status, _, created, err := s.r.CreateAndPrepare(ctx, same)
		require.NoError(t, err)
		assert.True(t, created, "the name is free")
		assert.NotEqual(t, before.StreamID, status.Agent.StreamID)
	})
}
