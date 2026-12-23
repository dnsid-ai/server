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

// Package zonefile is the DNSProvider that writes zone files in the RFC
// 1035 master file format, one per zone under a directory, for an
// authoritative nameserver to load: CoreDNS's file or auto plugin, BIND,
// NSD or Knot. It is meant
// for local testing beside such a server and owns its files outright:
// a line it did not write does not survive the next write. It is the
// only package that imports the DNS library.
package zonefile

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	dnsc "github.com/dnsid-ai/server/components/dns"
	"github.com/dnsid-ai/server/registry"
)

// Config is the zonefile plugin's dns block of the configuration file
// (ADR 0003). The composition root decodes the block into it.
type Config struct {
	// Dir is the directory the zone files are written to. Empty means
	// zones under the data directory.
	Dir string `yaml:"dir"`
	// Config holds the zones created at start besides the configured zone,
	// which is always created, and the records' TTL.
	dnsc.Config `yaml:",inline"`
	// Nameserver is the name in each zone's SOA and NS records. Empty
	// means ns.<zone>.
	Nameserver string `yaml:"nameserver"`
}

// negativeTTL is the SOA's minimum, how long a resolver may cache that a
// name has no records: a minute, so a name looked up before its agent is
// published resolves within a minute of the publish.
const negativeTTL = 60

// apexTTL is the TTL of the SOA and NS records the provider writes.
const apexTTL = 3600

// agentMarker is the comment on every record line that says which agent
// the record belongs to, so a reopened provider knows what it published.
const agentMarker = "agent "

// Provider implements registry.DNSProvider over a directory of zone
// files named db.<zone>. A zone is held when its file exists; every
// publish, and every remove of records the agent has, rewrites the
// zone's file with the SOA serial advanced, which is what a nameserver
// reloads on. It is safe for concurrent use.
type Provider struct {
	dir        string
	nameserver string
	ttl        time.Duration

	mu    sync.Mutex
	zones map[string]*zone
}

type zone struct {
	name   string
	serial uint32
	// agents holds each agent's records by agent name.
	agents map[string][]registry.Record
}

// Open returns a Provider over dir, creating the directory and a file
// for each zone that has none. nameserver names the SOA and NS of a
// zone the provider creates; empty means ns.<zone>. Every record is
// published with ttl; zero means dnsc.DefaultTTL.
func Open(dir string, zones []string, nameserver string, ttl time.Duration) (*Provider, error) {
	if dir == "" {
		return nil, errors.New("zonefile: a directory is required")
	}
	if ttl < 0 {
		return nil, fmt.Errorf("zonefile: a TTL of %s is negative", ttl)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("zonefile: %w", err)
	}
	p := &Provider{dir: dir, nameserver: dnsc.Normalize(nameserver), ttl: cmp.Or(ttl, dnsc.DefaultTTL), zones: make(map[string]*zone)}
	for _, name := range zones {
		name = dnsc.Normalize(name)
		if name == "" {
			return nil, errors.New("zonefile: a zone is required")
		}
		if _, err := p.zone(name); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		z := &zone{name: name, serial: 1, agents: make(map[string][]registry.Record)}
		if err := p.write(z, z.serial, z.agents); err != nil {
			return nil, err
		}
		p.zones[name] = z
	}
	return p, nil
}

// Path is the file of the zone, whether or not it exists.
func (p *Provider) Path(zone string) string {
	return filepath.Join(p.dir, "db."+dnsc.Normalize(zone))
}

// HasZone implements registry.DNSProvider.
func (p *Provider) HasZone(ctx context.Context, name string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.zone(dnsc.Normalize(name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Publish implements registry.DNSProvider.
func (p *Provider) Publish(ctx context.Context, zoneName, fqdn string, records []registry.Record) error {
	zoneName, fqdn, records, err := check(ctx, zoneName, fqdn, records)
	if err != nil {
		return err
	}
	for i := range records {
		records[i].TTL = p.ttl
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	z, err := p.held(zoneName)
	if err != nil {
		return err
	}
	return p.commit(z, fqdn, records)
}

// Remove implements registry.DNSProvider.
func (p *Provider) Remove(ctx context.Context, zoneName, fqdn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	zoneName, fqdn = dnsc.Normalize(zoneName), dnsc.Normalize(fqdn)
	p.mu.Lock()
	defer p.mu.Unlock()
	z, err := p.held(zoneName)
	if err != nil {
		return err
	}
	if _, ok := z.agents[fqdn]; !ok {
		return nil
	}
	return p.commit(z, fqdn, nil)
}

// Lookup returns the records published at the owner name, parsed from the
// file of the held zone that is the name's longest suffix. Only lines with
// an agent's marker count, so the zone's SOA and NS are not among them.
func (p *Provider) Lookup(ctx context.Context, name string) ([]registry.Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name = dnsc.Normalize(name)
	for suffix := name; suffix != ""; _, suffix, _ = strings.Cut(suffix, ".") {
		z, err := p.load(suffix)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var records []registry.Record
		for _, fqdn := range slices.Sorted(maps.Keys(z.agents)) {
			for _, r := range z.agents[fqdn] {
				if r.Name == name {
					records = append(records, r)
				}
			}
		}
		return records, nil
	}
	return nil, nil
}

// held returns the zone or ErrZoneNotHeld; the caller holds the lock.
func (p *Provider) held(name string) (*zone, error) {
	z, err := p.zone(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", registry.ErrZoneNotHeld, name)
	}
	return z, err
}

// zone returns the zone, loading its file the first time; the caller
// holds the lock. A zone with no file is fs.ErrNotExist.
func (p *Provider) zone(name string) (*zone, error) {
	if z, ok := p.zones[name]; ok {
		return z, nil
	}
	z, err := p.load(name)
	if err != nil {
		return nil, err
	}
	p.zones[name] = z
	return z, nil
}

// commit replaces the agent's records in z, or withdraws them when
// records is nil, by writing the file; z changes only when the write
// succeeded. The caller holds the lock.
func (p *Provider) commit(z *zone, fqdn string, records []registry.Record) error {
	agents := maps.Clone(z.agents)
	if records == nil {
		delete(agents, fqdn)
	} else {
		agents[fqdn] = records
	}
	serial := z.serial + 1
	if err := p.write(z, serial, agents); err != nil {
		return err
	}
	z.agents, z.serial = agents, serial
	return nil
}

// write renders the zone with the given serial and agents and replaces
// its file in one rename, so a nameserver never reads half a zone.
func (p *Provider) write(z *zone, serial uint32, agents map[string][]registry.Record) error {
	data, err := p.render(z, serial, agents)
	if err != nil {
		return err
	}
	path := p.Path(z.name)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("zonefile: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("zonefile: %w", err)
	}
	return nil
}

// render is the zone file: SOA and NS, then each agent's records with
// its marker.
func (p *Provider) render(z *zone, serial uint32, agents map[string][]registry.Record) ([]byte, error) {
	origin := dns.Fqdn(z.name)
	ns := dns.Fqdn(p.nameserver)
	if p.nameserver == "" {
		ns = "ns." + origin
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "$ORIGIN %s\n$TTL %d\n", origin, seconds(p.ttl))
	soa := &dns.SOA{
		Hdr:     dns.RR_Header{Name: origin, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: apexTTL},
		Ns:      ns,
		Mbox:    "hostmaster." + origin,
		Serial:  serial,
		Refresh: 7200,
		Retry:   3600,
		Expire:  1209600,
		Minttl:  negativeTTL,
	}
	fmt.Fprintln(&b, soa.String())
	fmt.Fprintln(&b, (&dns.NS{Hdr: dns.RR_Header{Name: origin, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: apexTTL}, Ns: ns}).String())
	for _, fqdn := range slices.Sorted(maps.Keys(agents)) {
		for _, r := range agents[fqdn] {
			rr, err := toRR(r)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&b, "%s\t; %s%s\n", rr.String(), agentMarker, fqdn)
		}
	}
	return b.Bytes(), nil
}

// load reads the zone's file: the SOA serial and each agent's records by
// their markers. A record with no marker is nobody's and is dropped.
func (p *Provider) load(name string) (*zone, error) {
	f, err := os.Open(p.Path(name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z := &zone{name: name, agents: make(map[string][]registry.Record)}
	zp := dns.NewZoneParser(f, dns.Fqdn(name), f.Name())
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		if soa, ok := rr.(*dns.SOA); ok {
			z.serial = soa.Serial
			continue
		}
		comment := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(zp.Comment()), ";"))
		fqdn, ok := strings.CutPrefix(comment, agentMarker)
		if !ok {
			continue
		}
		fqdn = dnsc.Normalize(fqdn)
		z.agents[fqdn] = append(z.agents[fqdn], fromRR(rr))
	}
	if err := zp.Err(); err != nil {
		return nil, fmt.Errorf("zonefile: %w", err)
	}
	return z, nil
}

// toRR builds the resource record, so a value no nameserver could load
// is refused before it reaches the file. A TXT value is split into
// character-strings of at most 255 bytes.
func toRR(r registry.Record) (dns.RR, error) {
	ttl := seconds(r.TTL)
	hdr := dns.RR_Header{Name: dns.Fqdn(r.Name), Class: dns.ClassINET, Ttl: ttl}
	if r.Type == "TXT" {
		hdr.Rrtype = dns.TypeTXT
		return &dns.TXT{Hdr: hdr, Txt: split(r.Value)}, nil
	}
	rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", hdr.Name, ttl, r.Type, r.Value))
	if err != nil {
		return nil, fmt.Errorf("zonefile: %s %s %q: %w", r.Name, r.Type, r.Value, err)
	}
	if rr == nil {
		return nil, fmt.Errorf("zonefile: %s %s %q: not a record", r.Name, r.Type, r.Value)
	}
	return rr, nil
}

// seconds is d as a DNS TTL, whole seconds rounded up, so a duration
// under a second is one second and not nothing.
func seconds(d time.Duration) uint32 {
	return uint32((d + time.Second - 1) / time.Second)
}

// fromRR is the record as the registry handed it: a TXT's strings
// joined, any other type's data in presentation form.
func fromRR(rr dns.RR) registry.Record {
	hdr := rr.Header()
	r := registry.Record{
		Name: dnsc.Normalize(hdr.Name),
		Type: dns.TypeToString[hdr.Rrtype],
		TTL:  time.Duration(hdr.Ttl) * time.Second,
	}
	if txt, ok := rr.(*dns.TXT); ok {
		r.Value = strings.Join(txt.Txt, "")
	} else {
		r.Value = strings.TrimPrefix(rr.String(), hdr.String())
	}
	return r
}

// split cuts a TXT value into character-strings of at most 255 bytes.
func split(value string) []string {
	if value == "" {
		return []string{""}
	}
	var parts []string
	for len(value) > 255 {
		parts = append(parts, value[:255])
		value = value[255:]
	}
	return append(parts, value)
}

// check is dns.Check plus what no zone file could carry: a CNAME at the
// apex, where the SOA and NS already are.
func check(ctx context.Context, zoneName, fqdn string, records []registry.Record) (string, string, []registry.Record, error) {
	zoneName, fqdn, records, err := dnsc.Check(ctx, zoneName, fqdn, records)
	if err != nil {
		return "", "", nil, err
	}
	for _, r := range records {
		if r.Type == "CNAME" && r.Name == zoneName {
			return "", "", nil, fmt.Errorf("zonefile: a CNAME cannot sit at the apex of %s beside its SOA and NS", zoneName)
		}
	}
	return zoneName, fqdn, records, nil
}
