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

package memory_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/registry"
)

func txt(name, value string) registry.Record {
	return registry.Record{Name: name, Type: "TXT", TTL: time.Minute, Value: value}
}

func TestHasZone(t *testing.T) {
	p := memory.New("Agents.Example.Test.", "other.example.test")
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

// TestRecords is the publish and remove contract: both calls
// idempotent, the records at each owner name, and names compared
// normalised.
func TestRecords(t *testing.T) {
	ctx := context.Background()
	p := memory.New("agents.example.test")
	const zone, fqdn = "agents.example.test", "alice.agents.example.test"
	first := []registry.Record{txt("_dnsid."+fqdn, "v=1"), {Name: fqdn, Type: "A", TTL: time.Minute, Value: "192.0.2.1"}}

	require.NoError(t, p.Remove(ctx, zone, fqdn), "remove before publish")

	require.NoError(t, p.Publish(ctx, zone, fqdn, first))
	require.NoError(t, p.Publish(ctx, zone, fqdn, first), "a second publish")
	require.NoError(t, p.Publish(ctx, "Agents.Example.Test.", "Alice.Agents.Example.Test.", first), "the same agent spelt differently")

	assert.Equal(t, []registry.Record{txt("_dnsid."+fqdn, "v=1")}, p.Lookup("_DNSID.alice.agents.example.test."), "the agent holds its records once, with normalised owner names")
	assert.Equal(t, []registry.Record{{Name: fqdn, Type: "A", TTL: time.Minute, Value: "192.0.2.1"}}, p.Lookup(fqdn))

	replaced := []registry.Record{txt("_dnsid."+fqdn, "v=2")}
	require.NoError(t, p.Publish(ctx, "Agents.Example.Test", "ALICE.agents.example.test.", replaced))
	assert.Equal(t, replaced, p.Lookup("_dnsid."+fqdn), "a publish with other records replaces them")
	assert.Empty(t, p.Lookup(fqdn), "a record the publish left out is gone")

	require.NoError(t, p.Remove(ctx, zone, fqdn))
	assert.Empty(t, p.Lookup("_dnsid."+fqdn), "remove withdraws every record")
	require.NoError(t, p.Remove(ctx, zone, fqdn), "a second remove")
	require.NoError(t, p.Publish(ctx, zone, fqdn, first), "publish after remove")
	assert.Equal(t, first[:1], p.Lookup("_dnsid."+fqdn))
}

func TestRefusesOtherZones(t *testing.T) {
	ctx := context.Background()
	p := memory.New("agents.example.test")
	records := []registry.Record{txt("_dnsid.alice.other.example.test", "v=1")}
	err := p.Publish(ctx, "other.example.test", "alice.other.example.test", records)
	assert.ErrorIs(t, err, registry.ErrZoneNotHeld, "a zone the provider does not hold")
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

// TestApex: an agent with the zone's own name is at its apex, and its
// records are published, replaced and withdrawn there like any other
// agent's.
func TestApex(t *testing.T) {
	ctx := context.Background()
	p := memory.New("agents.example.test")
	records := []registry.Record{txt("_dnsid.agents.example.test", "v=1"), {Name: "agents.example.test", Type: "A", Value: "192.0.2.1"}}

	require.NoError(t, p.Publish(ctx, "agents.example.test", "Agents.Example.Test.", records))
	assert.Len(t, p.Lookup("_dnsid.agents.example.test"), 1)
	assert.Equal(t, "192.0.2.1", p.Lookup("agents.example.test")[0].Value)
	require.NoError(t, p.Publish(ctx, "agents.example.test", "agents.example.test", records))
	assert.Len(t, p.Lookup("_dnsid.agents.example.test"), 1, "a second publish holds the records once")

	require.NoError(t, p.Publish(ctx, "agents.example.test", "agents.example.test", []registry.Record{txt("_dnsid.agents.example.test", "v=2")}))
	assert.Equal(t, "v=2", p.Lookup("_dnsid.agents.example.test")[0].Value)
	assert.Empty(t, p.Lookup("agents.example.test"))

	require.NoError(t, p.Remove(ctx, "agents.example.test", "agents.example.test"))
	assert.Empty(t, p.Lookup("_dnsid.agents.example.test"))
	require.NoError(t, p.Remove(ctx, "agents.example.test", "agents.example.test"))
}

func TestHonoursContext(t *testing.T) {
	p := memory.New("agents.example.test")
	const zone, fqdn = "agents.example.test", "alice.agents.example.test"
	records := []registry.Record{txt("_dnsid."+fqdn, "v=1")}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assert.ErrorIs(t, p.Publish(ctx, zone, fqdn, records), context.Canceled)
	assert.Empty(t, p.Lookup("_dnsid."+fqdn), "a cancelled publish stored nothing")

	require.NoError(t, p.Publish(context.Background(), zone, fqdn, records))
	assert.ErrorIs(t, p.Publish(ctx, zone, fqdn, []registry.Record{txt("_dnsid."+fqdn, "v=2")}), context.Canceled)
	assert.ErrorIs(t, p.Remove(ctx, zone, fqdn), context.Canceled)
	assert.Equal(t, records, p.Lookup("_dnsid."+fqdn), "a cancelled publish or remove changed nothing")
}

func TestConcurrentUse(t *testing.T) {
	p := memory.New("agents.example.test")
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		fqdn := string(rune('a'+i)) + ".agents.example.test"
		wg.Add(1)
		go func() {
			defer wg.Done()
			records := []registry.Record{txt("_dnsid."+fqdn, "v=1")}
			assert.NoError(t, p.Publish(ctx, "agents.example.test", fqdn, records))
			assert.NoError(t, p.Publish(ctx, "agents.example.test", fqdn, records))
			p.Lookup("_dnsid." + fqdn)
			_, err := p.HasZone(ctx, "agents.example.test")
			assert.NoError(t, err)
			assert.NoError(t, p.Remove(ctx, "agents.example.test", fqdn))
		}()
	}
	wg.Wait()
}
