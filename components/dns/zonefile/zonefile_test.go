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

package zonefile_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/dns/zonefile"
	"github.com/dnsid-ai/server/registry"
)

const zone, fqdn = "agents.example.test", "alice.agents.example.test"

func txt(name, value string) registry.Record {
	return registry.Record{Name: name, Type: "TXT", TTL: time.Minute, Value: value}
}

func open(t *testing.T, dir string, zones ...string) *zonefile.Provider {
	t.Helper()
	p, err := zonefile.Open(dir, zones, "")
	require.NoError(t, err)
	return p
}

// parse loads the zone's file with the DNS library's own parser, as a
// nameserver would, and returns its records in order.
func parse(t *testing.T, p *zonefile.Provider, zone string) []dns.RR {
	t.Helper()
	f, err := os.Open(p.Path(zone))
	require.NoError(t, err)
	defer f.Close()
	var rrs []dns.RR
	zp := dns.NewZoneParser(f, dns.Fqdn(zone), f.Name())
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		rrs = append(rrs, rr)
	}
	require.NoError(t, zp.Err())
	return rrs
}

func serial(t *testing.T, rrs []dns.RR) uint32 {
	t.Helper()
	for _, rr := range rrs {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa.Serial
		}
	}
	t.Fatal("no SOA")
	return 0
}

func ofType(rrs []dns.RR, name string, rrtype uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if rr.Header().Rrtype == rrtype && rr.Header().Name == dns.Fqdn(name) {
			out = append(out, rr)
		}
	}
	return out
}

func TestOpenCreatesTheZones(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zones")
	p := open(t, dir, "Agents.Example.Test.", "other.example.test")

	assert.FileExists(t, filepath.Join(dir, "db.agents.example.test"))
	assert.FileExists(t, filepath.Join(dir, "db.other.example.test"))
	rrs := parse(t, p, zone)
	assert.Equal(t, uint32(1), serial(t, rrs))
	require.Len(t, ofType(rrs, zone, dns.TypeSOA), 1)
	soa := ofType(rrs, zone, dns.TypeSOA)[0].(*dns.SOA)
	assert.Equal(t, "ns.agents.example.test.", soa.Ns, "the nameserver defaults to ns under the zone")
	assert.Equal(t, "hostmaster.agents.example.test.", soa.Mbox)
	require.Len(t, ofType(rrs, zone, dns.TypeNS), 1)
	assert.Equal(t, "ns.agents.example.test.", ofType(rrs, zone, dns.TypeNS)[0].(*dns.NS).Ns)

	for name, want := range map[string]bool{
		"agents.example.test":   true,
		"Agents.Example.Test.":  true,
		"other.example.test":    true,
		"example.test":          false,
		"x.agents.example.test": false,
		"test":                  false,
	} {
		held, err := p.HasZone(context.Background(), name)
		require.NoError(t, err)
		assert.Equalf(t, want, held, "HasZone(%q)", name)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.HasZone(ctx, zone)
	assert.ErrorIs(t, err, context.Canceled)

	t.Run("a second open keeps the file", func(t *testing.T) {
		before, err := os.ReadFile(p.Path(zone))
		require.NoError(t, err)
		open(t, dir, zone)
		after, err := os.ReadFile(p.Path(zone))
		require.NoError(t, err)
		assert.Equal(t, string(before), string(after))
	})

	t.Run("the nameserver can be named", func(t *testing.T) {
		q, err := zonefile.Open(t.TempDir(), []string{zone}, "ns1.example.test")
		require.NoError(t, err)
		rrs := parse(t, q, zone)
		assert.Equal(t, "ns1.example.test.", ofType(rrs, zone, dns.TypeSOA)[0].(*dns.SOA).Ns)
		assert.Equal(t, "ns1.example.test.", ofType(rrs, zone, dns.TypeNS)[0].(*dns.NS).Ns)
	})

	_, err = zonefile.Open("", []string{zone}, "")
	assert.Error(t, err, "a directory is required")
	_, err = zonefile.Open(t.TempDir(), []string{""}, "")
	assert.Error(t, err, "an empty zone is refused")
}

// TestRecords is the publish and remove contract on the file: the
// records as a nameserver parses them, the serial advancing on every
// write, both calls idempotent, and names compared normalised.
func TestRecords(t *testing.T) {
	ctx := context.Background()
	p := open(t, t.TempDir(), zone)
	long := strings.Repeat("x", 300)
	first := []registry.Record{
		txt("_dnsid."+fqdn, long),
		{Name: fqdn, Type: "a", TTL: 1500 * time.Millisecond, Value: "192.0.2.1"},
		{Name: "www." + fqdn, Type: "CNAME", Value: fqdn + "."},
	}

	require.NoError(t, p.Remove(ctx, zone, fqdn), "remove before publish")
	assert.Equal(t, uint32(1), serial(t, parse(t, p, zone)), "a remove of no records writes nothing")

	require.NoError(t, p.Publish(ctx, zone, fqdn, first))
	rrs := parse(t, p, zone)
	assert.Equal(t, uint32(2), serial(t, rrs), "a publish advances the serial")
	txts := ofType(rrs, "_dnsid."+fqdn, dns.TypeTXT)
	require.Len(t, txts, 1)
	assert.Equal(t, []string{long[:255], long[255:]}, txts[0].(*dns.TXT).Txt, "a long value is split into character-strings")
	assert.Equal(t, uint32(60), txts[0].Header().Ttl)
	as := ofType(rrs, fqdn, dns.TypeA)
	require.Len(t, as, 1)
	assert.Equal(t, "192.0.2.1", as[0].(*dns.A).A.String())
	assert.Equal(t, uint32(2), as[0].Header().Ttl, "a TTL is rounded up to whole seconds")
	cnames := ofType(rrs, "www."+fqdn, dns.TypeCNAME)
	require.Len(t, cnames, 1)
	assert.Equal(t, uint32(zonefile.DefaultTTL/time.Second), cnames[0].Header().Ttl, "a record with no TTL gets the default")

	require.NoError(t, p.Publish(ctx, "Agents.Example.Test.", "Alice.Agents.Example.Test.", first), "a second publish, the agent spelt differently")
	rrs = parse(t, p, zone)
	assert.Equal(t, uint32(3), serial(t, rrs), "every publish writes, unchanged records included")
	assert.Len(t, ofType(rrs, "_dnsid."+fqdn, dns.TypeTXT), 1, "the agent holds its records once")
	assert.Len(t, ofType(rrs, fqdn, dns.TypeA), 1)

	replaced := []registry.Record{txt("_dnsid."+fqdn, "v=2")}
	require.NoError(t, p.Publish(ctx, "Agents.Example.Test", "ALICE.agents.example.test.", replaced))
	rrs = parse(t, p, zone)
	assert.Equal(t, uint32(4), serial(t, rrs))
	txts = ofType(rrs, "_dnsid."+fqdn, dns.TypeTXT)
	require.Len(t, txts, 1)
	assert.Equal(t, []string{"v=2"}, txts[0].(*dns.TXT).Txt, "a publish with other records replaces them")
	assert.Empty(t, ofType(rrs, fqdn, dns.TypeA), "a record the publish left out is gone")

	require.NoError(t, p.Remove(ctx, zone, fqdn))
	rrs = parse(t, p, zone)
	assert.Equal(t, uint32(5), serial(t, rrs))
	assert.Empty(t, ofType(rrs, "_dnsid."+fqdn, dns.TypeTXT), "remove withdraws every record")
	assert.Len(t, rrs, 2, "only the SOA and NS remain")
	require.NoError(t, p.Remove(ctx, zone, fqdn), "a second remove")
	assert.Equal(t, uint32(5), serial(t, parse(t, p, zone)), "a second remove writes nothing")
	require.NoError(t, p.Publish(ctx, zone, fqdn, first), "publish after remove")
}

// TestApexRecords: an agent with the zone's own name has its records
// rendered beside the SOA and NS, loaded back by their markers when the
// provider is reopened, and withdrawn like any other agent's.
func TestApexRecords(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := open(t, dir, zone)
	apex := []registry.Record{txt("_dnsid."+zone, "v=1"), {Name: zone, Type: "A", TTL: 300 * time.Second, Value: "192.0.2.10"}}
	require.NoError(t, p.Publish(ctx, zone, zone, apex))
	require.NoError(t, p.Publish(ctx, zone, fqdn, []registry.Record{txt("_dnsid."+fqdn, "v=1")}))

	rrs := parse(t, p, zone)
	assert.Equal(t, uint32(3), serial(t, rrs))
	require.Len(t, ofType(rrs, zone, dns.TypeSOA), 1)
	require.Len(t, ofType(rrs, zone, dns.TypeNS), 1)
	as := ofType(rrs, zone, dns.TypeA)
	require.Len(t, as, 1, "the address record is at the apex")
	assert.Equal(t, "192.0.2.10", as[0].(*dns.A).A.String())
	assert.Equal(t, uint32(300), as[0].Header().Ttl)
	assert.Len(t, ofType(rrs, "_dnsid."+zone, dns.TypeTXT), 1)
	body, err := os.ReadFile(p.Path(zone))
	require.NoError(t, err)
	assert.Contains(t, string(body), "IN\tA\t192.0.2.10\t; agent "+zone+"\n", "the apex record carries its marker")

	q := open(t, dir, zone)
	require.NoError(t, q.Publish(ctx, zone, zone, apex), "a reopened provider publishes the apex agent again")
	rrs = parse(t, q, zone)
	assert.Len(t, ofType(rrs, zone, dns.TypeA), 1, "a reopened provider knows the apex agent, so it holds its records once")
	assert.Len(t, ofType(rrs, "_dnsid."+zone, dns.TypeTXT), 1)
	require.NoError(t, q.Publish(ctx, zone, zone, []registry.Record{txt("_dnsid."+zone, "v=2"), {Name: zone, Type: "AAAA", Value: "2001:db8::10"}}))
	rrs = parse(t, q, zone)
	assert.Empty(t, ofType(rrs, zone, dns.TypeA))
	assert.Len(t, ofType(rrs, zone, dns.TypeAAAA), 1)
	require.NoError(t, q.Remove(ctx, zone, zone))
	rrs = parse(t, q, zone)
	assert.Equal(t, uint32(6), serial(t, rrs))
	assert.Empty(t, ofType(rrs, "_dnsid."+zone, dns.TypeTXT))
	assert.Empty(t, ofType(rrs, zone, dns.TypeAAAA))
	assert.Len(t, ofType(rrs, "_dnsid."+fqdn, dns.TypeTXT), 1, "the agent under the apex keeps its record")
	assert.Len(t, rrs, 3, "the SOA, the NS and the other agent's TXT")
}

// TestReopenKnowsTheAgents: a provider opened over files another wrote
// knows which agent each record belongs to.
func TestReopenKnowsTheAgents(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := open(t, dir, zone)
	alice := []registry.Record{txt("_dnsid."+fqdn, "v=1"), {Name: fqdn, Type: "A", Value: "192.0.2.1"}}
	bob := []registry.Record{txt("_dnsid.bob."+zone, "v=1")}
	require.NoError(t, p.Publish(ctx, zone, fqdn, alice))
	require.NoError(t, p.Publish(ctx, zone, "bob."+zone, bob))

	q := open(t, dir, zone)
	require.NoError(t, q.Publish(ctx, zone, fqdn, alice))
	rrs := parse(t, q, zone)
	assert.Len(t, ofType(rrs, "_dnsid."+fqdn, dns.TypeTXT), 1, "the agent holds its records once")
	assert.Len(t, ofType(rrs, fqdn, dns.TypeA), 1)
	require.NoError(t, q.Remove(ctx, zone, fqdn))
	rrs = parse(t, q, zone)
	assert.Equal(t, uint32(5), serial(t, rrs), "the serial continues from the file")
	assert.Empty(t, ofType(rrs, fqdn, dns.TypeA))
	assert.Empty(t, ofType(rrs, "_dnsid."+fqdn, dns.TypeTXT))
	assert.Len(t, ofType(rrs, "_dnsid.bob."+zone, dns.TypeTXT), 1, "the other agent's records stay")
}

// TestFileDroppedInIsAZone: a zone file dropped into the directory is a
// held zone without a restart; the provider then owns it, so a line it
// did not write is gone after its first write.
func TestFileDroppedInIsAZone(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := open(t, dir, zone)
	held, err := p.HasZone(ctx, "other.example.test")
	require.NoError(t, err)
	require.False(t, held)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "db.other.example.test"), []byte(
		"$ORIGIN other.example.test.\n$TTL 300\n@ IN SOA ns.other.example.test. hostmaster.other.example.test. 41 7200 3600 1209600 60\n@ IN NS ns.other.example.test.\nns IN A 192.0.2.53\n"), 0o644))
	held, err = p.HasZone(ctx, "other.example.test")
	require.NoError(t, err)
	assert.True(t, held)

	require.NoError(t, p.Publish(ctx, "other.example.test", "carol.other.example.test", []registry.Record{txt("_dnsid.carol.other.example.test", "v=1")}))
	rrs := parse(t, p, "other.example.test")
	assert.Equal(t, uint32(42), serial(t, rrs), "the serial continues from the file's")
	assert.Empty(t, ofType(rrs, "ns.other.example.test", dns.TypeA), "a line the provider did not write is dropped")
	assert.Len(t, ofType(rrs, "_dnsid.carol.other.example.test", dns.TypeTXT), 1)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "db.broken.example.test"), []byte("not a zone\n"), 0o644))
	_, err = p.HasZone(ctx, "broken.example.test")
	assert.Error(t, err, "a file that is not a zone is an error, not a held zone")
}

func TestRefusals(t *testing.T) {
	ctx := context.Background()
	p := open(t, t.TempDir(), zone)
	before, err := os.ReadFile(p.Path(zone))
	require.NoError(t, err)
	records := []registry.Record{txt("_dnsid.alice.other.example.test", "v=1")}

	assert.ErrorIs(t, p.Publish(ctx, "other.example.test", "alice.other.example.test", records), registry.ErrZoneNotHeld)
	assert.ErrorIs(t, p.Remove(ctx, "other.example.test", "alice.other.example.test"), registry.ErrZoneNotHeld)

	err = p.Publish(ctx, zone, "alice.other.example.test", records)
	require.Error(t, err, "an agent outside the zone")
	assert.NotErrorIs(t, err, registry.ErrZoneNotHeld)
	assert.Error(t, p.Publish(ctx, zone, zone, []registry.Record{txt("_dnsid."+zone, "v=1"), {Name: zone, Type: "CNAME", Value: "ingress.example.test."}}), "a CNAME at the apex, beside the SOA and NS")
	assert.Error(t, p.Publish(ctx, zone, fqdn, []registry.Record{txt("bob."+zone, "v=1")}), "a record owned by another name")
	assert.Error(t, p.Publish(ctx, zone, fqdn, nil), "no records")
	assert.Error(t, p.Publish(ctx, zone, fqdn, []registry.Record{{Name: fqdn, Type: "A", Value: "not an address"}}), "a value no nameserver could load")
	assert.Error(t, p.Publish(ctx, zone, fqdn, []registry.Record{{Name: fqdn, Type: "NOPE", Value: "x"}}), "a type that does not exist")

	after, err := os.ReadFile(p.Path(zone))
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after), "a refused call wrote nothing")
	assert.NoFileExists(t, p.Path(zone)+".tmp")
}

func TestEndedContextChangesNothing(t *testing.T) {
	p := open(t, t.TempDir(), zone)
	records := []registry.Record{txt("_dnsid."+fqdn, "v=1")}
	require.NoError(t, p.Publish(context.Background(), zone, fqdn, records))
	before, err := os.ReadFile(p.Path(zone))
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, p.Publish(ctx, zone, "bob."+zone, records), context.Canceled)
	assert.ErrorIs(t, p.Publish(ctx, zone, fqdn, []registry.Record{txt("_dnsid."+fqdn, "v=2")}), context.Canceled)
	assert.ErrorIs(t, p.Remove(ctx, zone, fqdn), context.Canceled)

	after, err := os.ReadFile(p.Path(zone))
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after))
}

func TestConcurrentUse(t *testing.T) {
	ctx := context.Background()
	p := open(t, t.TempDir(), zone)
	var wg sync.WaitGroup
	for i := range 16 {
		agent := string(rune('a'+i)) + "." + zone
		wg.Go(func() {
			records := []registry.Record{txt("_dnsid."+agent, "v=1")}
			assert.NoError(t, p.Publish(ctx, zone, agent, records))
			assert.NoError(t, p.Publish(ctx, zone, agent, records))
			_, err := p.HasZone(ctx, zone)
			assert.NoError(t, err)
			assert.NoError(t, p.Remove(ctx, zone, agent))
		})
	}
	wg.Wait()
	rrs := parse(t, p, zone)
	assert.Equal(t, uint32(1+16*3), serial(t, rrs), "every write advanced the serial once")
	assert.Len(t, rrs, 2)
}
