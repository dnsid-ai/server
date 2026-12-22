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

// Package dnsprovidertest is the contract every registry.DNSProvider must
// honour. Run drives a provider through what the interface's comment
// promises, so the memory provider and any other implementation pass one
// suite.
package dnsprovidertest

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/dns"
	"github.com/dnsid-ai/server/registry"
)

// Provider is a registry.DNSProvider the contract can read back. The
// registry never reads DNS, so Lookup is declared here, in its only consumer.
type Provider interface {
	registry.DNSProvider

	// Lookup returns the records the provider has published at the owner
	// name, which the contract passes normalised, and none when it has
	// published nothing there. Records the zone itself carries, such as
	// its SOA and NS, are not among them.
	Lookup(ctx context.Context, name string) ([]registry.Record, error)
}

const (
	zone    = "agents.example.test"
	other   = "other.example.test"
	notHeld = "elsewhere.example.test"
	alice   = "alice." + zone
	bob     = "bob." + zone
)

// ttl is the TTL the registry gives every record it publishes.
const ttl = registry.RecordTTL * time.Second

// Run runs the suite against the providers newProvider returns. Each case
// gets a fresh provider holding the given zones and no records, so
// newProvider must return a new one on every call.
func Run(t *testing.T, newProvider func(t *testing.T, zones ...string) Provider) {
	t.Helper()
	cases := []struct {
		name string
		run  func(t *testing.T, p Provider)
	}{
		{"zones held", testZonesHeld},
		{"names that are not held zones", testZonesNotHeld},
		{"publish then read back", testPublish},
		{"publish twice", testPublishTwice},
		{"the same agent spelt differently", testSpelling},
		{"publish with fewer records drops the rest", testPublishFewer},
		{"publish changes a record's type", testPublishChangesType},
		{"remove before publish", testRemoveBeforePublish},
		{"remove withdraws every record", testRemove},
		{"remove twice", testRemoveTwice},
		{"publish after remove", testPublishAfterRemove},
		{"a zone not held", testZoneNotHeld},
		{"an agent outside its zone", testOutsideZone},
		{"a record owned by another name", testForeignRecord},
		{"no records", testNoRecords},
		{"an agent at the apex", testApex},
		{"other agents are left alone", testOthersLeftAlone},
		{"an ended context changes nothing", testEndedContext},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.run(t, newProvider(t, zone, other))
		})
	}
}

func txt(name, value string) registry.Record {
	return registry.Record{Name: name, Type: "TXT", TTL: ttl, Value: value}
}

func addr(name, rrtype, value string) registry.Record {
	return registry.Record{Name: name, Type: rrtype, TTL: ttl, Value: value}
}

// agentRecords is the record set the registry publishes for an agent: its
// _dnsid TXT and an address record at its name.
func agentRecords(fqdn, version string) []registry.Record {
	return []registry.Record{txt("_dnsid."+fqdn, "v="+version), addr(fqdn, "A", "192.0.2.1")}
}

// normal is the record as the contract compares it: names lower-cased
// without a trailing dot, the type upper-cased, and a CNAME's target
// normalised as a name.
func normal(r registry.Record) registry.Record {
	r.Name = dns.Normalize(r.Name)
	r.Type = strings.ToUpper(r.Type)
	if r.Type == "CNAME" {
		r.Value = dns.Normalize(r.Value)
	}
	return r
}

func sorted(records []registry.Record) []registry.Record {
	out := make([]registry.Record, len(records))
	for i, r := range records {
		out[i] = normal(r)
	}
	slices.SortFunc(out, func(a, b registry.Record) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Value, b.Value))
	})
	return out
}

// at asserts that the records at name are exactly want, in any order.
func at(t *testing.T, p Provider, name string, want ...registry.Record) {
	t.Helper()
	got, err := p.Lookup(context.Background(), name)
	require.NoErrorf(t, err, "Lookup(%s)", name)
	assert.Equalf(t, sorted(want), sorted(got), "the records at %s", name)
}

// holds asserts that the agent's record set is exactly records, each read
// back at its own name.
func holds(t *testing.T, p Provider, records []registry.Record) {
	t.Helper()
	byName := make(map[string][]registry.Record)
	for _, r := range records {
		byName[dns.Normalize(r.Name)] = append(byName[dns.Normalize(r.Name)], r)
	}
	for name, want := range byName {
		at(t, p, name, want...)
	}
}

// empty asserts that the provider has published nothing at each name.
func empty(t *testing.T, p Provider, names ...string) {
	t.Helper()
	for _, name := range names {
		at(t, p, name)
	}
}

func mustPublish(t *testing.T, p Provider, zone, fqdn string, records []registry.Record) {
	t.Helper()
	require.NoErrorf(t, p.Publish(context.Background(), zone, fqdn, records), "Publish(%s, %s)", zone, fqdn)
}

func mustRemove(t *testing.T, p Provider, zone, fqdn string) {
	t.Helper()
	require.NoErrorf(t, p.Remove(context.Background(), zone, fqdn), "Remove(%s, %s)", zone, fqdn)
}

func testZonesHeld(t *testing.T, p Provider) {
	for _, name := range []string{zone, other, "Agents.Example.Test.", "AGENTS.example.test", "other.example.test."} {
		held, err := p.HasZone(context.Background(), name)
		require.NoError(t, err)
		assert.Truef(t, held, "HasZone(%q)", name)
	}
}

func testZonesNotHeld(t *testing.T, p Provider) {
	for _, name := range []string{notHeld, "example.test", "test", alice, "x." + other, "agents.example", ""} {
		held, err := p.HasZone(context.Background(), name)
		require.NoError(t, err)
		assert.Falsef(t, held, "HasZone(%q)", name)
	}
}

func testPublish(t *testing.T, p Provider) {
	records := []registry.Record{txt("_dnsid."+alice, "v=1"), addr(alice, "A", "192.0.2.1"), addr(alice, "AAAA", "2001:db8::1")}
	mustPublish(t, p, zone, alice, records)
	holds(t, p, records)

	carol := "carol." + other
	cname := []registry.Record{txt("_dnsid."+carol, "v=1"), addr(carol, "CNAME", "ingress.example.test.")}
	mustPublish(t, p, other, carol, cname)
	holds(t, p, cname)
}

func testPublishTwice(t *testing.T, p Provider) {
	records := agentRecords(alice, "1")
	mustPublish(t, p, zone, alice, records)
	mustPublish(t, p, zone, alice, records)
	holds(t, p, records)
}

func testSpelling(t *testing.T, p Provider) {
	mustPublish(t, p, zone, alice, agentRecords(alice, "1"))
	spelt := []registry.Record{txt("_DNSID.Alice.Agents.Example.Test.", "v=1"), addr("ALICE.agents.example.test.", "a", "192.0.2.1")}
	mustPublish(t, p, "Agents.Example.Test.", "Alice.Agents.Example.Test.", spelt)
	holds(t, p, agentRecords(alice, "1"))

	mustPublish(t, p, "AGENTS.example.test", "alice.agents.example.test.", agentRecords(alice, "2"))
	holds(t, p, agentRecords(alice, "2"))
}

func testPublishFewer(t *testing.T, p Provider) {
	mustPublish(t, p, zone, alice, agentRecords(alice, "1"))
	fewer := []registry.Record{txt("_dnsid."+alice, "v=2")}
	mustPublish(t, p, zone, alice, fewer)
	holds(t, p, fewer)
	empty(t, p, alice)
}

func testPublishChangesType(t *testing.T, p Provider) {
	mustPublish(t, p, zone, alice, agentRecords(alice, "1"))
	changed := []registry.Record{txt("_dnsid."+alice, "v=2"), addr(alice, "CNAME", "ingress.example.test.")}
	mustPublish(t, p, zone, alice, changed)
	holds(t, p, changed)
}

func testRemoveBeforePublish(t *testing.T, p Provider) {
	mustRemove(t, p, zone, alice)
	empty(t, p, "_dnsid."+alice, alice)
}

func testRemove(t *testing.T, p Provider) {
	mustPublish(t, p, zone, alice, agentRecords(alice, "1"))
	mustRemove(t, p, zone, alice)
	empty(t, p, "_dnsid."+alice, alice)
}

func testRemoveTwice(t *testing.T, p Provider) {
	mustPublish(t, p, zone, alice, agentRecords(alice, "1"))
	mustRemove(t, p, zone, alice)
	mustRemove(t, p, "Agents.Example.Test.", "Alice.Agents.Example.Test.")
	empty(t, p, "_dnsid."+alice, alice)
}

func testPublishAfterRemove(t *testing.T, p Provider) {
	mustPublish(t, p, zone, alice, agentRecords(alice, "1"))
	mustRemove(t, p, zone, alice)
	mustPublish(t, p, zone, alice, agentRecords(alice, "2"))
	holds(t, p, agentRecords(alice, "2"))
}

func testZoneNotHeld(t *testing.T, p Provider) {
	ctx := context.Background()
	dave := "dave." + notHeld
	assert.ErrorIs(t, p.Publish(ctx, notHeld, dave, agentRecords(dave, "1")), registry.ErrZoneNotHeld)
	assert.ErrorIs(t, p.Remove(ctx, notHeld, dave), registry.ErrZoneNotHeld)
	empty(t, p, "_dnsid."+dave, dave)
}

func testOutsideZone(t *testing.T, p Provider) {
	carol := "carol." + other
	err := p.Publish(context.Background(), zone, carol, agentRecords(carol, "1"))
	require.Error(t, err, "an agent in a held zone other than the one named")
	assert.NotErrorIs(t, err, registry.ErrZoneNotHeld)
	empty(t, p, "_dnsid."+carol, carol)

	err = p.Publish(context.Background(), zone, "example.test", agentRecords("example.test", "1"))
	require.Error(t, err, "an agent above its zone")
	assert.NotErrorIs(t, err, registry.ErrZoneNotHeld)
	empty(t, p, "_dnsid.example.test", "example.test")
}

func testForeignRecord(t *testing.T, p Provider) {
	mustPublish(t, p, zone, alice, agentRecords(alice, "1"))
	err := p.Publish(context.Background(), zone, alice, []registry.Record{txt("_dnsid."+alice, "v=2"), txt("_dnsid."+bob, "v=1")})
	require.Error(t, err)
	assert.NotErrorIs(t, err, registry.ErrZoneNotHeld)
	holds(t, p, agentRecords(alice, "1"))
	empty(t, p, "_dnsid."+bob)
}

func testNoRecords(t *testing.T, p Provider) {
	mustPublish(t, p, zone, alice, agentRecords(alice, "1"))
	err := p.Publish(context.Background(), zone, alice, nil)
	require.Error(t, err)
	assert.NotErrorIs(t, err, registry.ErrZoneNotHeld)
	holds(t, p, agentRecords(alice, "1"))
}

func testApex(t *testing.T, p Provider) {
	mustPublish(t, p, zone, "Agents.Example.Test.", agentRecords(zone, "1"))
	mustPublish(t, p, zone, zone, agentRecords(zone, "1"))
	holds(t, p, agentRecords(zone, "1"))

	changed := []registry.Record{txt("_dnsid."+zone, "v=2"), addr(zone, "AAAA", "2001:db8::1")}
	mustPublish(t, p, zone, zone, changed)
	holds(t, p, changed)

	mustRemove(t, p, zone, zone)
	empty(t, p, "_dnsid."+zone, zone)
	mustRemove(t, p, zone, zone)
}

func testOthersLeftAlone(t *testing.T, p Provider) {
	below := "x." + alice
	carol := "carol." + other
	mustPublish(t, p, zone, bob, agentRecords(bob, "1"))
	mustPublish(t, p, zone, below, agentRecords(below, "1"))
	mustPublish(t, p, other, carol, agentRecords(carol, "1"))
	mustPublish(t, p, zone, zone, agentRecords(zone, "1"))

	mustPublish(t, p, zone, alice, agentRecords(alice, "1"))
	mustPublish(t, p, zone, alice, []registry.Record{txt("_dnsid."+alice, "v=2")})
	mustRemove(t, p, zone, alice)

	empty(t, p, "_dnsid."+alice, alice)
	for _, fqdn := range []string{bob, below, carol, zone} {
		holds(t, p, agentRecords(fqdn, "1"))
	}
}

func testEndedContext(t *testing.T, p Provider) {
	mustPublish(t, p, zone, alice, agentRecords(alice, "1"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.HasZone(ctx, zone)
	assert.ErrorIs(t, err, context.Canceled, "HasZone")
	assert.ErrorIs(t, p.Publish(ctx, zone, bob, agentRecords(bob, "1")), context.Canceled, "Publish of a new agent")
	assert.ErrorIs(t, p.Publish(ctx, zone, alice, agentRecords(alice, "2")), context.Canceled, "Publish over an agent's records")
	assert.ErrorIs(t, p.Remove(ctx, zone, alice), context.Canceled, "Remove")

	holds(t, p, agentRecords(alice, "1"))
	empty(t, p, "_dnsid."+bob, bob)
}
