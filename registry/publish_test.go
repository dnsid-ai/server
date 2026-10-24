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

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

// recordingProvider is the memory provider counting its calls, so a test
// can tell a republish from a first publish, and refusing every write
// when refuse is set.
type recordingProvider struct {
	*registry.MemoryDNSProvider
	publishes, updates, removes int
	refuse                      error
}

func (p *recordingProvider) Publish(ctx context.Context, zone, fqdn string, records []registry.Record) error {
	if p.refuse != nil {
		return p.refuse
	}
	p.publishes++
	return p.MemoryDNSProvider.Publish(ctx, zone, fqdn, records)
}

func (p *recordingProvider) Update(ctx context.Context, zone, fqdn string, records []registry.Record) error {
	if p.refuse != nil {
		return p.refuse
	}
	p.updates++
	return p.MemoryDNSProvider.Update(ctx, zone, fqdn, records)
}

func (p *recordingProvider) Remove(ctx context.Context, zone, fqdn string) error {
	if p.refuse != nil {
		return p.refuse
	}
	p.removes++
	return p.MemoryDNSProvider.Remove(ctx, zone, fqdn)
}

// publishingRegistry is a registry over a memory store with the fixture
// entity key, the given ingress and a recording provider holding the
// default zone and other.example.test.
func publishingRegistry(t *testing.T, ingress string) (*registry.Registry, *recordingProvider, registry.Store) {
	t.Helper()
	provider := &recordingProvider{MemoryDNSProvider: registry.NewMemoryDNSProvider("agents.example.test", "other.example.test")}
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{
		Zone: "agents.example.test", Entity: "example.test", BaseURL: "https://registry.example.test",
		Signer: fixtureSigner(t), DNSProvider: provider, Ingress: ingress,
	})
	return r, provider, store
}

// TestCreatePublishes is the done-when check on the registry side: after
// Create the provider holds the signed TXT record and the address record
// under the agent's zone, whichever zone that is, and the TXT value
// verifies as a relying party verifies it.
func TestCreatePublishes(t *testing.T) {
	r, provider, _ := publishingRegistry(t, "192.0.2.10")
	key, _ := publicJWK(t)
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
	assert.Equal(t, recordCanonical, string(rec.CanonicalContent()))
	sig, err := base64.RawURLEncoding.DecodeString(rec.Signature)
	require.NoError(t, err)
	assert.True(t, ed25519.Verify(testkeys.Public(t, "ed25519-a"), rec.CanonicalContent(), sig), "the published value verifies against the entity key")

	address := provider.Lookup(recordFQDN)
	require.Len(t, address, 1)
	assert.Equal(t, registry.Record{Name: recordFQDN, Type: "A", TTL: 300 * time.Second, Value: "192.0.2.10"}, address[0])

	records, err := r.Records(agent)
	require.NoError(t, err)
	assert.Equal(t, []registry.Record{
		{Name: "_dnsid." + recordFQDN + ".", Type: "TXT", TTL: 300 * time.Second, Value: txt[0].Value},
		{Name: recordFQDN + ".", Type: "A", TTL: 300 * time.Second, Value: "192.0.2.10"},
	}, records, "Records is what was published, with absolute names")

	t.Run("under a second held zone", func(t *testing.T) {
		agent, err := r.Create(context.Background(), registry.CreateRequest{Domain: "bob.other.example.test", OperationalKey: key})
		require.NoError(t, err)
		assert.Equal(t, "other.example.test", agent.Zone)
		assert.Len(t, provider.Lookup("_dnsid.bob.other.example.test"), 1)
		assert.Len(t, provider.Lookup("bob.other.example.test"), 1)
		// The records are the agent's in its zone: withdrawing them there
		// is what empties the names.
		require.NoError(t, provider.MemoryDNSProvider.Remove(context.Background(), "other.example.test", "bob.other.example.test"))
		assert.Empty(t, provider.Lookup("_dnsid.bob.other.example.test"))
		assert.Empty(t, provider.Lookup("bob.other.example.test"))
	})
}

// TestAddressRecord checks the address record each kind of ingress
// gives: an A for an IPv4 address, an AAAA for IPv6, a CNAME for a name,
// and none at all when no ingress is configured.
func TestAddressRecord(t *testing.T) {
	for name, tc := range map[string]struct {
		ingress string
		typ     string
		value   string
	}{
		"an IPv4 address": {"192.0.2.10", "A", "192.0.2.10"},
		"an IPv6 address": {"2001:db8::10", "AAAA", "2001:db8::10"},
		"a name":          {"Ingress.Example.Test.", "CNAME", "ingress.example.test."},
		"none":            {"", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r, provider, _ := publishingRegistry(t, tc.ingress)
			assert.Equal(t, tc.value, r.Ingress())
			key, _ := publicJWK(t)
			_, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
			require.NoError(t, err)
			assert.Len(t, provider.Lookup("_dnsid."+recordFQDN), 1)
			address := provider.Lookup(recordFQDN)
			if tc.typ == "" {
				assert.Empty(t, address, "no ingress, no address record")
				return
			}
			require.Len(t, address, 1)
			assert.Equal(t, tc.typ, address[0].Type)
			assert.Equal(t, tc.value, address[0].Value)
		})
	}
}

// TestNewRefusesIngress checks that an ingress that is neither an IP
// address nor a name fails New.
func TestNewRefusesIngress(t *testing.T) {
	_, err := registry.New(memoryStore(t), registry.Options{Zone: "agents.example.test", Ingress: "not an ingress!"})
	assert.ErrorIs(t, err, registry.ErrInvalidIngress)
	assert.ErrorContains(t, err, "not an ingress!")
}

// TestCreateRollsBackWhenPublishRefused: a provider that refuses leaves no
// agent behind, since the publish runs inside the store transaction.
func TestCreateRollsBackWhenPublishRefused(t *testing.T) {
	r, provider, store := publishingRegistry(t, "192.0.2.10")
	provider.refuse = errors.New("the DNS API is away")
	key, _ := publicJWK(t)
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
	r, provider, store := publishingRegistry(t, "ingress.example.test")
	key, _ := publicJWK(t)
	agent, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)

	records, err := r.Republish(context.Background(), "ABABABABABABABAB.Agents.Example.Test.")
	require.NoError(t, err)
	want, err := r.Records(agent)
	require.NoError(t, err)
	assert.Equal(t, want, records)
	assert.Equal(t, 1, provider.publishes)
	assert.Equal(t, 1, provider.updates)
	assert.Equal(t, "ingress.example.test.", provider.Lookup(recordFQDN)[0].Value)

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
