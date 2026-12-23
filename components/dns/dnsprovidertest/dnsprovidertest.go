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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/dns"
	"github.com/dnsid-ai/server/registry"
)

// Provider is a registry.DNSProvider the contract can read back. The
// registry never reads DNS, so Lookup is declared here, for the contract.
type Provider interface {
	registry.DNSProvider

	// Lookup returns every record at the owner name, which the contract
	// passes normalised, except the SOA and NS at a zone's apex, so the
	// contract also sees records it did not publish.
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

// ingress is the CNAME target the cases publish, under a reserved domain
// with a real top-level domain, since a hosted provider can refuse .test.
const ingress = "ingress.example.com."

// ttl is the TTL a provider with the default settings gives every record.
const ttl = dns.DefaultTTL

// Run runs the suite against the providers newProvider returns, each with
// the default TTL, passing it the zones to hold. Each case names its agents
// afresh and removes what it published when it ends, so a run against a
// real account leaves the zones as it found them, and newProvider may
// return the same provider each time.
func Run(t *testing.T, zones Zones, newProvider func(t *testing.T, zones ...string) Provider) {
	t.Helper()
	require.NotEmpty(t, zones.Held, "dnsprovidertest: Zones.Held is required")
	held, other := dns.Normalize(zones.Held), dns.Normalize(zones.Other)
	require.Falsef(t, other != "" && (within(held, other) || within(other, held)),
		"dnsprovidertest: zones %s and %s must not be one inside the other", held, other)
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
	names := []string{zones.Held}
	if zones.Other != "" {
		names = append(names, zones.Other)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.run(t, newSuite(t, held, other, newProvider(t, names...)))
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
	// carolZone is Other when there is one, and the held zone otherwise.
	carolZone string
}

func newSuite(t *testing.T, zone, other string, p Provider) *suite {
	carolZone := cmp.Or(other, zone)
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
		carol:   "carol-" + id + "." + carolZone,

		carolZone: carolZone,
	}
}

// within reports whether name is zone or under it.
func within(name, zone string) bool {
	return name == zone || strings.HasSuffix(name, "."+zone)
}

// respell is name in upper case with a trailing dot, the same DNS name.
func respell(name string) string {
	return strings.ToUpper(name) + "."
}

// record has no TTL, as the registry publishes it; the provider sets one.
func record(name, rrtype, value string) registry.Record {
	return registry.Record{Name: name, Type: rrtype, Value: value}
}

func txt(name, value string) registry.Record {
	return record(name, "TXT", value)
}

// agentRecords is the record set the registry publishes for an agent: its
// _dnsid TXT and an address record at its name.
func agentRecords(fqdn, version string) []registry.Record {
	return []registry.Record{txt("_dnsid."+fqdn, "v="+version), record(fqdn, "A", "192.0.2.1")}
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

func normalised(records []registry.Record) []registry.Record {
	out := make([]registry.Record, len(records))
	for i, r := range records {
		out[i] = normal(r)
	}
	return out
}

// recordsAt asserts that the records at name are exactly want, in any
// order, each with the default TTL.
func (s *suite) recordsAt(name string, want ...registry.Record) {
	s.t.Helper()
	got, err := s.p.Lookup(context.Background(), name)
	require.NoErrorf(s.t, err, "Lookup(%s)", name)
	want = normalised(want)
	for i := range want {
		want[i].TTL = ttl
	}
	assert.ElementsMatchf(s.t, want, normalised(got), "the records at %s", name)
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

// attempt calls Publish and, when the case ends, removes the agent and any
// other agent its records name, each from the held zone it is in. It fails
// the case if a remove fails or a record is left.
func (s *suite) attempt(ctx context.Context, zone, fqdn string, records []registry.Record) error {
	s.t.Helper()
	s.t.Cleanup(func() {
		owners := map[string]bool{dns.Normalize(fqdn): true}
		for _, r := range records {
			owners[strings.TrimPrefix(dns.Normalize(r.Name), "_dnsid.")] = true
		}
		for owner := range owners {
			if zone := s.zoneOf(owner); zone != "" {
				if err := s.p.Remove(context.Background(), zone, owner); err != nil {
					s.t.Errorf("cleanup: Remove(%s, %s): %v", zone, owner, err)
				}
			}
		}
		for _, r := range records {
			s.recordsAt(dns.Normalize(r.Name))
		}
	})
	return s.p.Publish(ctx, zone, fqdn, records)
}

// zoneOf is the held zone the agent is in, or empty when it is in neither.
func (s *suite) zoneOf(fqdn string) string {
	switch {
	case within(fqdn, s.zone):
		return s.zone
	case s.other != "" && within(fqdn, s.other):
		return s.other
	}
	return ""
}

func (s *suite) publish(zone, fqdn string, records []registry.Record) {
	s.t.Helper()
	require.NoErrorf(s.t, s.attempt(context.Background(), zone, fqdn, records), "Publish(%s, %s)", zone, fqdn)
}

// requireApexFree stops the case when the zone's apex already has records,
// so a run against a real account never replaces or removes them.
func (s *suite) requireApexFree() {
	s.t.Helper()
	for _, name := range []string{"_dnsid." + s.zone, s.zone} {
		records, err := s.p.Lookup(context.Background(), name)
		require.NoErrorf(s.t, err, "Lookup(%s)", name)
		require.Emptyf(s.t, records, "dnsprovidertest: %s already has records; give a zone set aside for testing", name)
	}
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
		names = append(names, s.zone[:i])
	}
	for _, name := range names {
		held, err := s.p.HasZone(context.Background(), name)
		require.NoError(t, err)
		assert.Falsef(t, held, "HasZone(%q)", name)
	}
}

func testPublish(t *testing.T, s *suite) {
	records := []registry.Record{txt("_dnsid."+s.alice, "v=1"), record(s.alice, "A", "192.0.2.1"), record(s.alice, "AAAA", "2001:db8::1")}
	s.publish(s.zone, s.alice, records)
	s.holds(records)

	cname := []registry.Record{txt("_dnsid."+s.carol, "v=1"), record(s.carol, "CNAME", ingress)}
	s.publish(s.carolZone, s.carol, cname)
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
	spelt := []registry.Record{txt(respell("_dnsid."+s.alice), "v=1"), record(respell(s.alice), "A", "192.0.2.1")}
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
	changed := []registry.Record{txt("_dnsid."+s.alice, "v=2"), record(s.alice, "CNAME", ingress)}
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
	s.remove(respell(s.zone), respell(s.alice))
	s.holdsNothing(s.alice)
	s.remove(s.zone, s.alice)
	s.holdsNothing(s.alice)
}

func testPublishAfterRemove(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	s.remove(s.zone, s.alice)
	s.publish(s.zone, s.alice, agentRecords(s.alice, "2"))
	s.holds(agentRecords(s.alice, "2"))
}

func testZoneNotHeld(t *testing.T, s *suite) {
	dave := "dave." + s.notHeld
	assert.ErrorIs(t, s.attempt(context.Background(), s.notHeld, dave, agentRecords(dave, "1")), registry.ErrZoneNotHeld)
	assert.ErrorIs(t, s.p.Remove(context.Background(), s.notHeld, dave), registry.ErrZoneNotHeld)
	s.holdsNothing(dave)
}

func testOutsideZone(t *testing.T, s *suite) {
	outside := []string{s.outside}
	if s.other != "" {
		outside = append(outside, s.carol)
	}
	for _, fqdn := range outside {
		s.refused(s.attempt(context.Background(), s.zone, fqdn, agentRecords(fqdn, "1")), "an agent outside the zone")
		s.holdsNothing(fqdn)
	}
}

func testForeignRecord(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	err := s.attempt(context.Background(), s.zone, s.alice, []registry.Record{txt("_dnsid."+s.alice, "v=2"), txt("_dnsid."+s.bob, "v=1")})
	s.refused(err, "a record owned by another name")
	s.holds(agentRecords(s.alice, "1"))
	s.recordsAt("_dnsid." + s.bob)
}

func testNoRecords(t *testing.T, s *suite) {
	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	s.refused(s.attempt(context.Background(), s.zone, s.alice, nil), "nil records")
	s.refused(s.attempt(context.Background(), s.zone, s.alice, []registry.Record{}), "an empty record set")
	s.holds(agentRecords(s.alice, "1"))
}

func testApex(t *testing.T, s *suite) {
	s.requireApexFree()
	s.publish(s.zone, respell(s.zone), agentRecords(s.zone, "1"))
	s.publish(s.zone, s.zone, agentRecords(s.zone, "1"))
	s.holds(agentRecords(s.zone, "1"))

	changed := []registry.Record{txt("_dnsid."+s.zone, "v=2"), record(s.zone, "AAAA", "2001:db8::1")}
	s.publish(s.zone, s.zone, changed)
	s.holds(changed)

	s.remove(s.zone, s.zone)
	s.holdsNothing(s.zone)
	s.remove(s.zone, s.zone)
}

func testOthersLeftAlone(t *testing.T, s *suite) {
	s.requireApexFree()
	below := "x." + s.alice
	others := map[string]string{s.bob: s.zone, below: s.zone, s.carol: s.carolZone}
	for fqdn, zone := range others {
		s.publish(zone, fqdn, agentRecords(fqdn, "1"))
	}
	s.publish(s.zone, s.zone, agentRecords(s.zone, "1"))

	s.publish(s.zone, s.alice, agentRecords(s.alice, "1"))
	s.publish(s.zone, s.alice, []registry.Record{txt("_dnsid."+s.alice, "v=2")})
	s.remove(s.zone, s.alice)
	s.holdsNothing(s.alice)
	s.holds(agentRecords(s.zone, "1"))

	s.remove(s.zone, s.zone)
	s.holdsNothing(s.zone)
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
	assert.ErrorIs(t, s.attempt(ctx, s.zone, s.bob, agentRecords(s.bob, "1")), context.Canceled, "Publish of a new agent")
	assert.ErrorIs(t, s.attempt(ctx, s.zone, s.alice, agentRecords(s.alice, "2")), context.Canceled, "Publish over an agent's records")
	assert.ErrorIs(t, s.p.Remove(ctx, s.zone, s.alice), context.Canceled, "Remove")

	s.holds(agentRecords(s.alice, "1"))
	s.holdsNothing(s.bob)
}
