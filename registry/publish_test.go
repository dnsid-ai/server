package registry_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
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

// recordingProvider is the memory provider counting its calls, so a test
// can tell a republish from a first publish, and refusing every write
// when refuse is set.
type recordingProvider struct {
	*dnsmemory.Provider
	publishes, updates, removes int
	refuse                      error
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

func (p *recordingProvider) Update(ctx context.Context, zone, fqdn string, records []registry.Record) error {
	if p.refuse != nil {
		return p.refuse
	}
	p.updates++
	return p.Provider.Update(ctx, zone, fqdn, records)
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

// TestCreatePublishes is the done-when check on the registry side: after
// Create the provider holds the signed TXT record and the address record
// under the agent's zone, whichever zone that is, and the TXT value
// verifies as a relying party verifies it.
func TestCreatePublishes(t *testing.T) {
	r, provider, _ := publishingRegistry(t, "https://registry.example.test")
	key := otherKey(t)
	agent, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	require.Equal(t, recordFQDN, agent.FQDN)
	assert.Equal(t, 1, provider.publishes)
	assert.Equal(t, 0, provider.updates)

	txt := provider.Lookup("_dnsid." + recordFQDN)
	require.Len(t, txt, 1)
	assert.Equal(t, registry.Record{Name: "_dnsid." + recordFQDN, Type: "TXT", TTL: 300 * time.Second, Value: txt[0].Value}, txt[0])
	rec, err := dnsid.ParseTXTRecord(txt[0].Value)
	require.NoError(t, err)
	require.NoError(t, rec.Validate(recordFQDN))
	assert.Equal(t, recordCanonical(agent), string(rec.CanonicalContent()))
	sig, err := base64.RawURLEncoding.DecodeString(rec.Signature)
	require.NoError(t, err)
	assert.True(t, ed25519.Verify(testkeys.Public(t, "ed25519-a"), rec.CanonicalContent(), sig), "the published value verifies against the entity key")

	address := provider.Lookup(recordFQDN)
	require.Len(t, address, 1)
	assert.Equal(t, registry.Record{Name: recordFQDN, Type: "CNAME", TTL: 300 * time.Second, Value: "registry.example.test."}, address[0], "the name resolves to the external URL's host")

	records, err := r.Records(agent)
	require.NoError(t, err)
	assert.Equal(t, []registry.Record{
		{Name: "_dnsid." + recordFQDN + ".", Type: "TXT", TTL: 300 * time.Second, Value: txt[0].Value},
		{Name: recordFQDN + ".", Type: "CNAME", TTL: 300 * time.Second, Value: "registry.example.test."},
	}, records, "Records is what was published, with absolute names")

	t.Run("under a second held zone", func(t *testing.T) {
		agent, err := r.Create(context.Background(), registry.CreateRequest{Domain: "bob.other.example.test", OperationalKey: key})
		require.NoError(t, err)
		assert.Equal(t, "other.example.test", agent.Zone)
		assert.Len(t, provider.Lookup("_dnsid.bob.other.example.test"), 1)
		assert.Len(t, provider.Lookup("bob.other.example.test"), 1)
		// The records are the agent's in its zone: withdrawing them there
		// is what empties the names.
		require.NoError(t, provider.Provider.Remove(context.Background(), "other.example.test", "bob.other.example.test"))
		assert.Empty(t, provider.Lookup("_dnsid.bob.other.example.test"))
		assert.Empty(t, provider.Lookup("bob.other.example.test"))
	})
}

// TestCreateApex: a requested name that is itself a held zone registers
// at the zone apex when the external URL's host is an IP literal, with
// the TXT at _dnsid.<zone> and the address record at the zone's own
// name; with a name as the host it is refused and nothing is stored,
// since a CNAME cannot sit beside the SOA and NS.
func TestCreateApex(t *testing.T) {
	key := otherKey(t)
	for externalURL, want := range map[string]registry.Record{
		"https://192.0.2.10":     {Name: "other.example.test", Type: "A", TTL: 300 * time.Second, Value: "192.0.2.10"},
		"https://[2001:db8::10]": {Name: "other.example.test", Type: "AAAA", TTL: 300 * time.Second, Value: "2001:db8::10"},
	} {
		t.Run(externalURL, func(t *testing.T) {
			r, provider, store := publishingRegistry(t, externalURL)
			agent, err := r.Create(context.Background(), registry.CreateRequest{Domain: "Other.Example.Test.", OperationalKey: key})
			require.NoError(t, err)
			assert.Equal(t, "other.example.test", agent.FQDN)
			assert.Equal(t, agent.FQDN, agent.Zone, "an apex agent's zone is its own name")
			stored, err := store.GetAgent(context.Background(), agent.FQDN)
			require.NoError(t, err)
			assert.Equal(t, agent.FQDN, stored.Zone)

			txt := provider.Lookup("_dnsid.other.example.test")
			require.Len(t, txt, 1)
			rec, err := dnsid.ParseTXTRecord(txt[0].Value)
			require.NoError(t, err)
			require.NoError(t, rec.Validate("other.example.test"))
			assert.Equal(t, "https://other.example.test"+registry.OperationalKeyPath, rec.KeyURI, "ku is on the apex host")
			address := provider.Lookup("other.example.test")
			require.Len(t, address, 1)
			assert.Equal(t, want, address[0])
		})
	}

	t.Run("a name as the host", func(t *testing.T) {
		r, provider, store := publishingRegistry(t, "https://ingress.example.test")
		_, err := r.Create(context.Background(), registry.CreateRequest{Domain: "other.example.test", OperationalKey: key})
		assert.ErrorIs(t, err, registry.ErrApexNeedsAddress)
		assert.ErrorContains(t, err, "ingress.example.test.")
		assert.Empty(t, provider.Lookup("_dnsid.other.example.test"))
		assert.Equal(t, 0, provider.publishes, "the provider was not asked")
		all, err := store.ListAgents(context.Background(), "", 0)
		require.NoError(t, err)
		assert.Empty(t, all, "nothing was stored")

		agent, err := r.Create(context.Background(), registry.CreateRequest{Domain: "bob.other.example.test", OperationalKey: key})
		require.NoError(t, err, "a name under the apex still takes the CNAME")
		assert.Equal(t, "CNAME", provider.Lookup(agent.FQDN)[0].Type)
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
			key := otherKey(t)
			_, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
			require.NoError(t, err)
			assert.Len(t, provider.Lookup("_dnsid."+recordFQDN), 1)
			address := provider.Lookup(recordFQDN)
			require.Len(t, address, 1)
			assert.Equal(t, tc.typ, address[0].Type)
			assert.Equal(t, tc.value, address[0].Value)
		})
	}
}

// TestCreateRollsBackWhenPublishRefused: a provider that refuses leaves no
// agent behind, since the publish runs inside the store transaction.
func TestCreateRollsBackWhenPublishRefused(t *testing.T) {
	r, provider, store := publishingRegistry(t, "https://registry.example.test")
	provider.refuse = errors.New("the DNS API is away")
	key := otherKey(t)
	_, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.ErrorIs(t, err, provider.refuse)
	assert.ErrorContains(t, err, "publishing the records of "+recordFQDN)
	_, err = store.GetAgent(context.Background(), recordFQDN)
	assert.ErrorIs(t, err, registry.ErrAgentNotFound, "the registration did not happen")
	assert.Empty(t, provider.Lookup("_dnsid."+recordFQDN))

	provider.refuse = nil
	_, err = r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err, "the name is free for the next attempt")
}

// TestRepublish checks the signature route's call: the provider sees an
// update and the records come back as published; a name that is not held
// or not a name, and an agent whose records are withdrawn, are refused.
func TestRepublish(t *testing.T) {
	r, provider, store := publishingRegistry(t, "https://registry.example.test")
	key := otherKey(t)
	agent, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)

	records, err := r.Republish(context.Background(), "ABABABABABABABAB.Agents.Example.Test.")
	require.NoError(t, err)
	want, err := r.Records(agent)
	require.NoError(t, err)
	assert.Equal(t, want, records)
	assert.Equal(t, 1, provider.publishes)
	assert.Equal(t, 1, provider.updates)
	assert.Equal(t, "registry.example.test.", provider.Lookup(recordFQDN)[0].Value)

	_, err = r.Republish(context.Background(), "nobody.agents.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	_, err = r.Republish(context.Background(), "not a name")
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)

	provider.refuse = errors.New("the DNS API is away")
	_, err = r.Republish(context.Background(), recordFQDN)
	assert.ErrorIs(t, err, provider.refuse)
	provider.refuse = nil

	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t0))
	require.NoError(t, agent.Transition(dnsidlog.AgentStateRetired, t0))
	require.NoError(t, store.UpdateAgent(context.Background(), agent))
	_, err = r.Republish(context.Background(), recordFQDN)
	assert.ErrorIs(t, err, registry.ErrNotPublished)
	assert.Equal(t, 1, provider.updates, "a withdrawn agent is not republished")
}

// TestPublished checks which states have records in DNS.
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
