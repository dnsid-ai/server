package registry_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

func txt(name, value string) registry.Record {
	return registry.Record{Name: name, Type: "TXT", TTL: time.Minute, Value: value}
}

func TestMemoryDNSProviderHasZone(t *testing.T) {
	p := registry.NewMemoryDNSProvider("Agents.Example.Test.", "other.example.test")
	assert.Equal(t, []string{"agents.example.test", "other.example.test"}, p.Zones(), "zones are normalised and sorted")
	for name, want := range map[string]bool{
		"agents.example.test":   true,
		"Agents.Example.Test.":  true,
		"other.example.test":    true,
		"example.test":          false,
		"x.agents.example.test": false,
		"test":                  false,
		"":                      false,
	} {
		held, err := p.HasZone(context.Background(), name)
		require.NoError(t, err)
		assert.Equalf(t, want, held, "HasZone(%q)", name)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.HasZone(ctx, "agents.example.test")
	assert.ErrorIs(t, err, context.Canceled)
}

// TestMemoryDNSProviderRecords is the publish, update and remove contract:
// the three refusals, the records at each owner name, and names compared
// normalised.
func TestMemoryDNSProviderRecords(t *testing.T) {
	ctx := context.Background()
	p := registry.NewMemoryDNSProvider("agents.example.test")
	const zone, fqdn = "agents.example.test", "alice.agents.example.test"
	first := []registry.Record{txt("_dnsid."+fqdn, "v=1"), {Name: fqdn, Type: "A", TTL: time.Minute, Value: "192.0.2.1"}}

	err := p.Update(ctx, zone, fqdn, first)
	assert.ErrorIs(t, err, registry.ErrNoRecords, "update before publish")
	err = p.Remove(ctx, zone, fqdn)
	assert.ErrorIs(t, err, registry.ErrNoRecords, "remove before publish")

	require.NoError(t, p.Publish(ctx, zone, fqdn, first))
	err = p.Publish(ctx, zone, fqdn, first)
	assert.ErrorIs(t, err, registry.ErrRecordsExist, "a second publish")
	err = p.Publish(ctx, "Agents.Example.Test.", "Alice.Agents.Example.Test.", first)
	assert.ErrorIs(t, err, registry.ErrRecordsExist, "the same agent spelt differently")

	assert.Equal(t, []registry.Record{txt("_dnsid."+fqdn, "v=1")}, p.Lookup("_DNSID.alice.agents.example.test."), "records are stored with normalised owner names")
	assert.Equal(t, []registry.Record{{Name: fqdn, Type: "A", TTL: time.Minute, Value: "192.0.2.1"}}, p.Lookup(fqdn))

	updated := []registry.Record{txt("_dnsid."+fqdn, "v=2")}
	require.NoError(t, p.Update(ctx, "Agents.Example.Test", "ALICE.agents.example.test.", updated))
	assert.Equal(t, updated, p.Lookup("_dnsid."+fqdn), "update replaces the agent's records")
	assert.Empty(t, p.Lookup(fqdn), "a record the update left out is gone")

	require.NoError(t, p.Remove(ctx, zone, fqdn))
	assert.Empty(t, p.Lookup("_dnsid."+fqdn), "remove withdraws every record")
	err = p.Remove(ctx, zone, fqdn)
	assert.ErrorIs(t, err, registry.ErrNoRecords, "a second remove")
	require.NoError(t, p.Publish(ctx, zone, fqdn, first), "publish after remove is a first publish again")
}

func TestMemoryDNSProviderRefusesOtherZones(t *testing.T) {
	ctx := context.Background()
	p := registry.NewMemoryDNSProvider("agents.example.test")
	records := []registry.Record{txt("_dnsid.alice.other.example.test", "v=1")}
	err := p.Publish(ctx, "other.example.test", "alice.other.example.test", records)
	assert.ErrorIs(t, err, registry.ErrZoneNotHeld, "a zone the provider does not hold")
	err = p.Update(ctx, "other.example.test", "alice.other.example.test", records)
	assert.ErrorIs(t, err, registry.ErrZoneNotHeld)
	err = p.Remove(ctx, "other.example.test", "alice.other.example.test")
	assert.ErrorIs(t, err, registry.ErrZoneNotHeld)

	err = p.Publish(ctx, "agents.example.test", "alice.other.example.test", records)
	require.Error(t, err, "an agent outside the zone")
	assert.NotErrorIs(t, err, registry.ErrZoneNotHeld)
	err = p.Publish(ctx, "agents.example.test", "alice.agents.example.test", []registry.Record{txt("bob.agents.example.test", "v=1")})
	require.Error(t, err, "a record owned by another name")
	err = p.Publish(ctx, "agents.example.test", "alice.agents.example.test", nil)
	require.Error(t, err, "no records")
	assert.Empty(t, p.Lookup("_dnsid.alice.other.example.test"), "a refused publish stored nothing")
}

// TestMemoryDNSProviderApex: an agent with the zone's own name is at
// its apex, and its records are published, replaced and withdrawn there
// like any other agent's.
func TestMemoryDNSProviderApex(t *testing.T) {
	ctx := context.Background()
	p := registry.NewMemoryDNSProvider("agents.example.test")
	records := []registry.Record{txt("_dnsid.agents.example.test", "v=1"), {Name: "agents.example.test", Type: "A", Value: "192.0.2.1"}}

	require.NoError(t, p.Publish(ctx, "agents.example.test", "Agents.Example.Test.", records))
	assert.Len(t, p.Lookup("_dnsid.agents.example.test"), 1)
	assert.Equal(t, "192.0.2.1", p.Lookup("agents.example.test")[0].Value)
	assert.ErrorIs(t, p.Publish(ctx, "agents.example.test", "agents.example.test", records), registry.ErrRecordsExist)

	require.NoError(t, p.Update(ctx, "agents.example.test", "agents.example.test", []registry.Record{txt("_dnsid.agents.example.test", "v=2")}))
	assert.Equal(t, "v=2", p.Lookup("_dnsid.agents.example.test")[0].Value)
	assert.Empty(t, p.Lookup("agents.example.test"))

	require.NoError(t, p.Remove(ctx, "agents.example.test", "agents.example.test"))
	assert.Empty(t, p.Lookup("_dnsid.agents.example.test"))
	assert.ErrorIs(t, p.Remove(ctx, "agents.example.test", "agents.example.test"), registry.ErrNoRecords)
}

func TestMemoryDNSProviderHonoursContext(t *testing.T) {
	p := registry.NewMemoryDNSProvider("agents.example.test")
	const zone, fqdn = "agents.example.test", "alice.agents.example.test"
	records := []registry.Record{txt("_dnsid."+fqdn, "v=1")}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assert.ErrorIs(t, p.Publish(ctx, zone, fqdn, records), context.Canceled)
	assert.Empty(t, p.Lookup("_dnsid."+fqdn), "a cancelled publish stored nothing")

	require.NoError(t, p.Publish(context.Background(), zone, fqdn, records))
	assert.ErrorIs(t, p.Update(ctx, zone, fqdn, []registry.Record{txt("_dnsid."+fqdn, "v=2")}), context.Canceled)
	assert.ErrorIs(t, p.Remove(ctx, zone, fqdn), context.Canceled)
	assert.Equal(t, records, p.Lookup("_dnsid."+fqdn), "a cancelled update or remove changed nothing")
}

func TestMemoryDNSProviderConcurrentUse(t *testing.T) {
	p := registry.NewMemoryDNSProvider("agents.example.test")
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		fqdn := string(rune('a'+i)) + ".agents.example.test"
		wg.Add(1)
		go func() {
			defer wg.Done()
			records := []registry.Record{txt("_dnsid."+fqdn, "v=1")}
			assert.NoError(t, p.Publish(ctx, "agents.example.test", fqdn, records))
			assert.NoError(t, p.Update(ctx, "agents.example.test", fqdn, records))
			p.Lookup("_dnsid." + fqdn)
			_, err := p.HasZone(ctx, "agents.example.test")
			assert.NoError(t, err)
			assert.NoError(t, p.Remove(ctx, "agents.example.test", fqdn))
		}()
	}
	wg.Wait()
}
