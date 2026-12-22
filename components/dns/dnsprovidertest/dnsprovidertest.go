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
// promises, so the memory and zonefile providers and any other
// implementation pass one suite.
package dnsprovidertest

import (
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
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
// registry never reads DNS, so Lookup is declared here, for the contract.
type Provider interface {
	registry.DNSProvider

	// Lookup returns the records the provider has published at the owner
	// name, which the contract passes normalised, and none when it has
	// published nothing there. Records the zone itself carries, such as
	// its SOA and NS, are not among them.
	Lookup(ctx context.Context, name string) ([]registry.Record, error)
}

// Zones are the zones a run publishes into. Held is required; Other is a
// second held zone, and the cases that need one skip their part of it when
// it is empty. Against a real account, give zones set aside for testing:
// the apex cases publish and remove records at Held's own name.
type Zones struct {
	Held  string
	Other string
}

// ExampleZones are zones under example.test, for a provider that creates
// the zones it is given, such as memory and zonefile.
var ExampleZones = Zones{Held: "agents.example.test", Other: "other.example.test"}

// ttl is the TTL the registry gives every record it publishes.
const ttl = registry.RecordTTL * time.Second

// Run runs the suite against the providers newProvider returns, passing it
// the zones to hold. Each case names its agents afresh and removes what it
// published when it ends, so a run against a real account leaves the zones
// as it found them, and newProvider may return the same provider each time.
func Run(t *testing.T, zones Zones, newProvider func(t *testing.T, zones ...string) Provider) {
	t.Helper()
	require.NotEmpty(t, zones.Held, "dnsprovidertest: Zones.Held is required")
	cases := []struct {
		name string
		run  func(t *testing.T, s *suite)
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
	held := []string{zones.Held}
	if zones.Other != "" {
		held = append(held, zones.Other)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.run(t, newSuite(t, zones, newProvider(t, held...)))
		})
	}
}

// suite is one case's provider, zones and agent names. The names carry a
// random label, so concurrent or failed runs do not see each other's
// records.
type suite struct {
	t       *testing.T
	p       Provider
	zone    string
	other   string
	notHeld string
	outside string
	alice   string
	bob     string
	carol   string
}

func newSuite(t *testing.T, zones Zones, p Provider) *suite {
	zone, other := dns.Normalize(zones.Held), dns.Normalize(zones.Other)
	id := fmt.Sprintf("%08x", rand.Uint32())
	return &suite{
		t:       t,
		p:       p,
		zone:    zone,
		other:   other,
		notHeld: "not-held-" + id + "." + zone,
		outside: "carol-" + id + ".outside-" + zone,
		alice:   "alice-" + id + "." + zone,
		bob:     "bob-" + id + "." + zone,
		carol:   "carol-" + id + "." + cmp.Or(other, zone),
	}
}

// respell is name in upper case with a trailing dot, the same DNS name.
func respell(name string) string {
	return strings.ToUpper(name) + "."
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

// normalSorted is the records normalised and in one order.
func normalSorted(records []registry.Record) []registry.Record {
	out := make([]registry.Record, len(records))
	for i, r := range records {
		out[i] = normal(r)
	}
	slices.SortFunc(out, func(a, b registry.Record) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Value, b.Value))
	})
	return out
}

// recordsAt asserts that the records at name are exactly want, in any order.
func (s *suite) recordsAt(name string, want ...registry.Record) {
	s.t.Helper()
	got, err := s.p.Lookup(context.Background(), name)
	require.NoErrorf(s.t, err, "Lookup(%s)", name)
	assert.Equalf(s.t, normalSorted(want), normalSorted(got), "the records at %s", name)
}

// holds asserts that the agent's record set is exactly records, each read
// back at its own name.
func (s *suite) holds(records []registry.Record) {
	s.t.Helper()
	byName := make(map[string][]registry.Record)
	for _, r := range records {
		name := dns.Normalize(r.Name)
		byName[name] = append(byName[name], r)
	}
	for name, want := range byName {
		s.recordsAt(name, want...)
	}
}

// holdsNothing asserts that the agent at each fqdn has no records at its
// name or its _dnsid name.
func (s *suite) holdsNothing(fqdns ...string) {
	s.t.Helper()
	for _, fqdn := range fqdns {
		s.recordsAt("_dnsid." + fqdn)
		s.recordsAt(fqdn)
	}
}

// publish publishes the agent's records and removes them when the case
// ends.
func (s *suite) publish(zone, fqdn string, records []registry.Record) {
	s.t.Helper()
	s.t.Cleanup(func() { _ = s.p.Remove(context.Background(), zone, fqdn) })
	require.NoErrorf(s.t, s.p.Publish(context.Background(), zone, fqdn, records), "Publish(%s, %s)", zone, fqdn)
}

func (s *suite) remove(zone, fqdn string) {
	s.t.Helper()
	require.NoErrorf(s.t, s.p.Remove(context.Background(), zone, fqdn), "Remove(%s, %s)", zone, fqdn)
}

// refused asserts that a publish was refused for itself, not for its zone.
func (s *suite) refused(err error, msg string) {
	s.t.Helper()
	require.Error(s.t, err, msg)
	assert.NotErrorIs(s.t, err, registry.ErrZoneNotHeld, msg)
}

func testZonesHeld(t *testing.T, s *suite) {
	names := []string{s.zone, respell(s.zone)}
	if s.other != "" {
		names = append(names, s.other, respell(s.other))
	}
	for _, name := range names {
		held, err := s.p.HasZone(context.Background(), name)
		require.NoError(t, err)
		assert.Truef(t, held, "HasZone(%q)", name)
	}
}

func testZonesNotHeld(t *testing.T, s *suite) {
	names := []string{s.notHeld, s.outside, s.alice, "x." + s.zone, ""}
	if i := strings.LastIndex(s.zone, "."); i > 0 {
		_, parent, _ := strings.Cut(s.zone, ".")
		names = append(names, s.zone[:i], parent)
	}
	for _, name := range names {
		held, err := s.p.HasZone(context.Background(), name)
		require.NoError(t, err)
		assert.Falsef(t, held, "HasZone(%q)", name)
	}
}

func testPublish(t *testing.T, s *suite) {
	records := []registry.Record{txt("_dnsid."+s.alice, "v=1"), addr(s.alice, "A", "192.0.2.1"), addr(s.alice, "AAAA", "2001:db8::1")}
	s.publish(s.zone, s.alice, records)
	s.holds(records)

	cname := []registry.Record{txt("_dnsid."+s.carol, "v=1"), addr(s.carol, "CNAME", "ingress.example.test.")}
	s.publish(cmp.Or(s.other, s.zone), s.carol, cname)
	s.holds(cname)
}

func testPublishTwice(t *testing.T, s *suite) {
	records := agentRecords(s.alice, "1")
	s.publish(s.zone, s.alice, records)
	s.publish(s.zone, s.alice, records)
	s.holds(records)
}

func testSpelling(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	spelt := []registry.Record{txt(respell("_dnsid."+s.alice), "v=1"), addr(respell(s.alice), "a", "192.0.2.1")}
	s.publish(respell(s.zone), respell(s.alice), spelt)
	s.holds(agentRecords(s.alice, "1"))

	s.publish(strings.ToUpper(s.zone), s.alice+".", agentRecords(s.alice, "2"))
	s.holds(agentRecords(s.alice, "2"))
}

func testPublishFewer(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	fewer := []registry.Record{txt("_dnsid."+s.alice, "v=2")}
	s.publish(s.zone, s.alice, fewer)
	s.holds(fewer)
	s.recordsAt(s.alice)
}

func testPublishChangesType(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	changed := []registry.Record{txt("_dnsid."+s.alice, "v=2"), addr(s.alice, "CNAME", "ingress.example.test.")}
	s.publish(s.zone, s.alice, changed)
	s.holds(changed)
}

func testRemoveBeforePublish(t *testing.T, s *suite) {
	s.remove(s.zone, s.alice)
	s.holdsNothing(s.alice)
}

func testRemove(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	s.remove(s.zone, s.alice)
	s.holdsNothing(s.alice)
}

func testRemoveTwice(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	s.remove(s.zone, s.alice)
	s.remove(respell(s.zone), respell(s.alice))
	s.holdsNothing(s.alice)
}

func testPublishAfterRemove(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	s.remove(s.zone, s.alice)
	s.publish(s.zone, s.alice, agentRecords(s.alice, "2"))
	s.holds(agentRecords(s.alice, "2"))
}

func testZoneNotHeld(t *testing.T, s *suite) {
	ctx := context.Background()
	dave := "dave." + s.notHeld
	assert.ErrorIs(t, s.p.Publish(ctx, s.notHeld, dave, agentRecords(dave, "1")), registry.ErrZoneNotHeld)
	assert.ErrorIs(t, s.p.Remove(ctx, s.notHeld, dave), registry.ErrZoneNotHeld)
	s.holdsNothing(dave)
}

func testOutsideZone(t *testing.T, s *suite) {
	outside := []string{s.outside}
	if s.other != "" {
		outside = append(outside, s.carol)
	}
	for _, fqdn := range outside {
		s.refused(s.p.Publish(context.Background(), s.zone, fqdn, agentRecords(fqdn, "1")), "an agent outside the zone")
		s.holdsNothing(fqdn)
	}
}

func testForeignRecord(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	err := s.p.Publish(context.Background(), s.zone, s.alice, []registry.Record{txt("_dnsid."+s.alice, "v=2"), txt("_dnsid."+s.bob, "v=1")})
	s.refused(err, "a record owned by another name")
	s.holds(agentRecords(s.alice, "1"))
	s.recordsAt("_dnsid." + s.bob)
}

func testNoRecords(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	s.refused(s.p.Publish(context.Background(), s.zone, s.alice, nil), "no records")
	s.holds(agentRecords(s.alice, "1"))
}

func testApex(t *testing.T, s *suite) {
	s.publish(s.zone, respell(s.zone), agentRecords(s.zone, "1"))
	s.publish(s.zone, s.zone, agentRecords(s.zone, "1"))
	s.holds(agentRecords(s.zone, "1"))

	changed := []registry.Record{txt("_dnsid."+s.zone, "v=2"), addr(s.zone, "AAAA", "2001:db8::1")}
	s.publish(s.zone, s.zone, changed)
	s.holds(changed)

	s.remove(s.zone, s.zone)
	s.holdsNothing(s.zone)
	s.remove(s.zone, s.zone)
}

func testOthersLeftAlone(t *testing.T, s *suite) {
	below := "x." + s.alice
	others := map[string]string{s.bob: s.zone, below: s.zone, s.zone: s.zone}
	if s.other != "" {
		others[s.carol] = s.other
	}
	for fqdn, zone := range others {
		s.publish(zone, fqdn, agentRecords(fqdn, "1"))
	}

	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	s.publish(s.zone, s.alice, []registry.Record{txt("_dnsid."+s.alice, "v=2")})
	s.remove(s.zone, s.alice)

	s.holdsNothing(s.alice)
	for fqdn := range others {
		s.holds(agentRecords(fqdn, "1"))
	}
}

func testEndedContext(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := s.p.HasZone(ctx, s.zone)
	assert.ErrorIs(t, err, context.Canceled, "HasZone")
	assert.ErrorIs(t, s.p.Publish(ctx, s.zone, s.bob, agentRecords(s.bob, "1")), context.Canceled, "Publish of a new agent")
	assert.ErrorIs(t, s.p.Publish(ctx, s.zone, s.alice, agentRecords(s.alice, "2")), context.Canceled, "Publish over an agent's records")
	assert.ErrorIs(t, s.p.Remove(ctx, s.zone, s.alice), context.Canceled, "Remove")

	s.holds(agentRecords(s.alice, "1"))
	s.holdsNothing(s.bob)
}
