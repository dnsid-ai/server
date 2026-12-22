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
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

// recordingProvider is the memory provider counting the calls that took,
// and refusing every write while refuse is set.
type recordingProvider struct {
	*dnsmemory.Provider
	publishes, removes int
	refuse             error
	// removeDelay is how long Remove takes, unless ctx ends first.
	removeDelay time.Duration
}

func (p *recordingProvider) Publish(ctx context.Context, zone, fqdn string, records []registry.Record) error {
	if p.refuse != nil {
		return p.refuse
	}
	p.publishes++
	return p.Provider.Publish(ctx, zone, fqdn, records)
}

func (p *recordingProvider) Remove(ctx context.Context, zone, fqdn string) error {
	if p.refuse != nil {
		return p.refuse
	}
	select {
	case <-time.After(p.removeDelay):
	case <-ctx.Done():
		return ctx.Err()
	}
	p.removes++
	return p.Provider.Remove(ctx, zone, fqdn)
}

// lookup returns the records the provider holds at the owner name.
func lookup(t *testing.T, p interface {
	Lookup(context.Context, string) ([]registry.Record, error)
}, name string) []registry.Record {
	t.Helper()
	records, err := p.Lookup(context.Background(), name)
	require.NoError(t, err)
	return records
}

// publishingRegistry is a registry over a memory store with the fixture
// entity key, the given external URL and a recording provider holding
// the default zone and other.example.test.
func publishingRegistry(t *testing.T, externalURL string) (*registry.Registry, *recordingProvider, registry.Store) {
	t.Helper()
	provider := &recordingProvider{Provider: dnsmemory.New("agents.example.test", "other.example.test")}
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{
		Zone: "agents.example.test", Entity: "example.test", ExternalURL: externalURL,
		Signer: fixtureSigner(t), DNSProvider: provider,
	})
	return r, provider, store
}

// publishedKey is the public half of the rfc8037-private fixture, with
// the kid the registry gives it, as the operational key of the agents
// publish_test registers, since the entity key is ed25519-a.
func publishedKey(t *testing.T) registry.OperationalKey {
	t.Helper()
	var jwk map[string]string
	require.NoError(t, json.Unmarshal(testkeys.JWK(t, "rfc8037-private"), &jwk))
	delete(jwk, "d")
	public, err := json.Marshal(jwk)
	require.NoError(t, err)
	key, err := registry.ParseOperationalKey(public)
	require.NoError(t, err)
	return key
}

// issue prepares, countersigns and submits the ISSUANCE of the agent at
// fqdn, registered under publishedKey, and runs the resume Run would.
func issue(t *testing.T, r *registry.Registry, fqdn string) {
	t.Helper()
	ctx := context.Background()
	prepared, err := r.PreparedIssuance(ctx, fqdn)
	require.NoError(t, err)
	_, err = r.Submit(ctx, fqdn, countersign(t, entryLR(t, prepared), prepared, keyProvider(t, "rfc8037-private")))
	require.NoError(t, err)
	_, err = registry.ResumeAcknowledged(ctx, r, fqdn)
	require.NoError(t, err)
}

// TestCreatePublishesNothing: registration writes nothing to DNS; the
// records wait for the ISSUANCE to be journaled.
func TestCreatePublishesNothing(t *testing.T) {
	r, provider, _ := publishingRegistry(t, "https://registry.example.test")
	agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: publishedKey(t)})
	require.NoError(t, err)
	require.Equal(t, recordFQDN, agent.FQDN)
	assert.Equal(t, 0, provider.publishes, "the provider was not asked")
	assert.Empty(t, lookup(t, provider, "_dnsid."+recordFQDN))
	assert.Empty(t, lookup(t, provider, recordFQDN))
}

// TestSubmitPublishes is the done-when check on the registry side: after
// the submit's resume the provider holds the signed TXT record and the
// address record under the agent's zone, whichever zone that is, and the
// TXT value verifies as a relying party verifies it.
func TestSubmitPublishes(t *testing.T) {
	r, provider, _ := publishingRegistry(t, "https://registry.example.test")
	key := publishedKey(t)
	agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key})
	require.NoError(t, err)
	issue(t, r, agent.FQDN)
	assert.Equal(t, 1, provider.publishes)

	txt := lookup(t, provider, "_dnsid."+recordFQDN)
	require.Len(t, txt, 1)
	assert.Equal(t, registry.Record{Name: "_dnsid." + recordFQDN, Type: "TXT", TTL: 300 * time.Second, Value: txt[0].Value}, txt[0])
	rec, err := dnsid.ParseTXTRecord(txt[0].Value)
	require.NoError(t, err)
	require.NoError(t, rec.Validate(recordFQDN))
	assert.Equal(t, recordCanonical(agent), string(rec.CanonicalContent()))
	sig, err := base64.RawURLEncoding.DecodeString(rec.Signature)
	require.NoError(t, err)
	assert.True(t, ed25519.Verify(testkeys.Public(t, "ed25519-a"), rec.CanonicalContent(), sig), "the published value verifies against the entity key")

	address := lookup(t, provider, recordFQDN)
	require.Len(t, address, 1)
	assert.Equal(t, registry.Record{Name: recordFQDN, Type: "CNAME", TTL: 300 * time.Second, Value: "registry.example.test."}, address[0], "the name resolves to the external URL's host")

	records, err := r.Records(agent)
	require.NoError(t, err)
	assert.Equal(t, []registry.Record{
		{Name: "_dnsid." + recordFQDN + ".", Type: "TXT", TTL: 300 * time.Second, Value: txt[0].Value},
		{Name: recordFQDN + ".", Type: "CNAME", TTL: 300 * time.Second, Value: "registry.example.test."},
	}, records, "Records is what was published, with absolute names")

	t.Run("under a second held zone", func(t *testing.T) {
		agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "bob.other.example.test", OperationalKey: key})
		require.NoError(t, err)
		assert.Equal(t, "other.example.test", agent.Zone)
		issue(t, r, agent.FQDN)
		assert.Len(t, lookup(t, provider, "_dnsid.bob.other.example.test"), 1)
		assert.Len(t, lookup(t, provider, "bob.other.example.test"), 1)
		// The records are the agent's in its zone: withdrawing them there
		// is what empties the names.
		require.NoError(t, provider.Provider.Remove(context.Background(), "other.example.test", "bob.other.example.test"))
		assert.Empty(t, lookup(t, provider, "_dnsid.bob.other.example.test"))
		assert.Empty(t, lookup(t, provider, "bob.other.example.test"))
	})
}

// TestCreateApex: a requested name that is itself a held zone registers
// at the zone apex when the external URL's host is an IP literal, and
// its submit publishes the TXT at _dnsid.<zone> and the address record at
// the zone's own name; with a name as the host it is refused and nothing is stored,
// since a CNAME cannot sit beside the SOA and NS.
func TestCreateApex(t *testing.T) {
	key := publishedKey(t)
	for externalURL, want := range map[string]registry.Record{
		"https://192.0.2.10":     {Name: "other.example.test", Type: "A", TTL: 300 * time.Second, Value: "192.0.2.10"},
		"https://[2001:db8::10]": {Name: "other.example.test", Type: "AAAA", TTL: 300 * time.Second, Value: "2001:db8::10"},
	} {
		t.Run(externalURL, func(t *testing.T) {
			r, provider, store := publishingRegistry(t, externalURL)
			agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "Other.Example.Test.", OperationalKey: key})
			require.NoError(t, err)
			assert.Equal(t, "other.example.test", agent.FQDN)
			assert.Equal(t, agent.FQDN, agent.Zone, "an apex agent's zone is its own name")
			stored, err := store.GetAgent(context.Background(), agent.FQDN)
			require.NoError(t, err)
			assert.Equal(t, agent.FQDN, stored.Zone)

			issue(t, r, agent.FQDN)
			txt := lookup(t, provider, "_dnsid.other.example.test")
			require.Len(t, txt, 1)
			rec, err := dnsid.ParseTXTRecord(txt[0].Value)
			require.NoError(t, err)
			require.NoError(t, rec.Validate("other.example.test"))
			assert.Equal(t, "https://other.example.test"+registry.OperationalKeyPath, rec.KeyURI, "ku is on the apex host")
			address := lookup(t, provider, "other.example.test")
			require.Len(t, address, 1)
			assert.Equal(t, want, address[0])
		})
	}

	t.Run("a name as the host", func(t *testing.T) {
		r, provider, store := publishingRegistry(t, "https://ingress.example.test")
		_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "other.example.test", OperationalKey: key})
		assert.ErrorIs(t, err, registry.ErrApexNeedsAddress)
		assert.ErrorContains(t, err, "ingress.example.test.")
		assert.Empty(t, lookup(t, provider, "_dnsid.other.example.test"))
		assert.Equal(t, 0, provider.publishes, "the provider was not asked")
		all, err := store.ListAgents(context.Background(), registry.ListQuery{})
		require.NoError(t, err)
		assert.Empty(t, all, "nothing was stored")

		agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: "bob.other.example.test", OperationalKey: key})
		require.NoError(t, err, "a name under the apex still takes the CNAME")
		issue(t, r, agent.FQDN)
		assert.Equal(t, "CNAME", lookup(t, provider, agent.FQDN)[0].Type)
	})
}

// TestAddressRecord checks the address record each kind of external URL
// host gives: an A for an IPv4 literal, an AAAA for IPv6, a CNAME for a
// name, and a CNAME to the zone when no external URL is set, since the
// external URL then defaults to the zone.
func TestAddressRecord(t *testing.T) {
	for name, tc := range map[string]struct {
		externalURL string
		typ         string
		value       string
	}{
		"an IPv4 literal": {"https://192.0.2.10", "A", "192.0.2.10"},
		"an IPv6 literal": {"https://[2001:db8::10]:8443", "AAAA", "2001:db8::10"},
		"a name":          {"https://Registry.Example.Test:8443", "CNAME", "registry.example.test."},
		"none":            {"", "CNAME", "agents.example.test."},
	} {
		t.Run(name, func(t *testing.T) {
			r, provider, _ := publishingRegistry(t, tc.externalURL)
			_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: publishedKey(t)})
			require.NoError(t, err)
			issue(t, r, recordFQDN)
			assert.Len(t, lookup(t, provider, "_dnsid."+recordFQDN), 1)
			address := lookup(t, provider, recordFQDN)
			require.Len(t, address, 1)
			assert.Equal(t, tc.typ, address[0].Type)
			assert.Equal(t, tc.value, address[0].Value)
		})
	}
}

// failingCreate is a store whose CreateAgent fails while fail is set.
type failingCreate struct {
	registry.Store
	fail error
}

func (s *failingCreate) CreateAgent(ctx context.Context, a *registry.Agent) error {
	if s.fail != nil {
		return s.fail
	}
	return s.Store.CreateAgent(ctx, a)
}

func (s *failingCreate) InTransaction(ctx context.Context, fn func(tx registry.Store) error) error {
	return s.Store.InTransaction(ctx, func(tx registry.Store) error {
		return fn(&failingCreate{Store: tx, fail: s.fail})
	})
}

// TestCreateRefusedCommitLeavesNothing: a registration whose store write
// fails makes no provider call, so a retry of the name registers.
func TestCreateRefusedCommitLeavesNothing(t *testing.T) {
	provider := &recordingProvider{Provider: dnsmemory.New("agents.example.test")}
	store := &failingCreate{Store: memoryStore(t), fail: errors.New("the disk is full")}
	r := newRegistry(t, store, registry.Options{Zone: "agents.example.test", Signer: fixtureSigner(t), DNSProvider: provider})
	_, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: publishedKey(t)})
	require.ErrorIs(t, err, store.fail)
	assert.Equal(t, 0, provider.publishes+provider.removes, "the provider was not asked")
	assert.Empty(t, lookup(t, provider, "_dnsid."+recordFQDN))

	store.fail = nil
	_, err = r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: publishedKey(t)})
	require.NoError(t, err, "the name is free for the next attempt")
}

// TestPublished checks which states should have records in DNS.
func TestPublished(t *testing.T) {
	for state, want := range map[dnsidlog.AgentState]bool{
		dnsidlog.AgentStatePending:      false,
		dnsidlog.AgentStateProvisioning: true,
		dnsidlog.AgentStateVerifying:    false,
		dnsidlog.AgentStateActive:       true,
		dnsidlog.AgentStateRetired:      false,
		dnsidlog.AgentStateRevoked:      false,
	} {
		assert.Equal(t, want, registry.Published(state), state)
	}
}

// TestDNSStateFollowsTheSync: an ACTIVE agent whose DNS write failed
// reports dns pending, with its finished ISSUANCE kept as a row and not
// listed, until a later run writes DNS; then it reports published (#239).
func TestDNSStateFollowsTheSync(t *testing.T) {
	ctx := context.Background()
	r, provider, _ := publishingRegistry(t, "https://registry.example.test")
	agent, err := r.Create(ctx, registry.CreateRequest{FQDN: recordFQDN, OperationalKey: publishedKey(t)})
	require.NoError(t, err)
	status, err := r.Status(ctx, agent.FQDN)
	require.NoError(t, err)
	assert.Equal(t, registry.DNSNone, status.DNS, "nothing written at registration")

	provider.refuse = errors.New("the provider is down")
	prepared, err := r.PreparedIssuance(ctx, agent.FQDN)
	require.NoError(t, err)
	_, err = r.Submit(ctx, agent.FQDN, countersign(t, entryLR(t, prepared), prepared, keyProvider(t, "rfc8037-private")))
	require.NoError(t, err)
	pending, err := registry.ResumeAcknowledged(ctx, r, agent.FQDN)
	require.NoError(t, err)
	assert.True(t, pending, "the failed sync keeps the row")
	status, err = r.Status(ctx, agent.FQDN)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, status.Agent.State)
	require.NotNil(t, status.Head)
	assert.Empty(t, status.Pending, "the head covers the row")
	assert.Equal(t, registry.DNSPending, status.DNS, "ACTIVE, but its records are not written")
	_, err = r.Cancel(ctx, agent.FQDN, "")
	var refused *registry.TransitionError
	require.ErrorAs(t, err, &refused)
	assert.NotErrorIs(t, err, registry.ErrIssuanceInProgress, "the ISSUANCE is the head, so the identity is issued")

	provider.refuse = nil
	pending, err = registry.ResumeAcknowledged(ctx, r, agent.FQDN)
	require.NoError(t, err)
	assert.False(t, pending)
	status, err = r.Status(ctx, agent.FQDN)
	require.NoError(t, err)
	assert.Equal(t, registry.DNSPublished, status.DNS)
	assert.Len(t, lookup(t, provider, "_dnsid."+agent.FQDN), 1)
}
