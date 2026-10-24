// Package zonefile is the DNSProvider that writes RFC 1035 master files,
// one per zone under a directory, for an authoritative nameserver to
// load: CoreDNS's file or auto plugin, BIND, NSD or Knot. It is the only
// package that imports the DNS library.
package zonefile

import (
	"bytes"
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

	"github.com/dnsid-ai/server/registry"
)

// Config is the zonefile plugin's dns block of the configuration file
// (ADR 0003). The composition root decodes the block into it.
type Config struct {
	// Dir is the directory the zone files are written to. Empty means
	// zones under the data directory.
	Dir string `yaml:"dir"`
	// Zones are the zones created at start besides the configured zone,
	// which is always created.
	Zones []string `yaml:"zones"`
	// Nameserver is the name in each zone's SOA and NS records. Empty
	// means ns.<zone>.
	Nameserver string `yaml:"nameserver"`
}

// DefaultTTL is the TTL of a record published with none.
const DefaultTTL = 60 * time.Second

// apexTTL is the TTL of the SOA and NS records the provider writes.
const apexTTL = 3600

// agentMarker is the comment on every record line that says which agent
// the record belongs to, so a reopened provider knows what it published.
const agentMarker = "agent "

// Provider implements registry.DNSProvider over a directory of zone
// files named db.<zone>. A zone is held when its file exists; every
// publish, update and remove rewrites the zone's file with the SOA
// serial advanced, which is what a nameserver reloads on. Records in a
// file that the provider did not write are kept. It is safe for
// concurrent use.
type Provider struct {
	dir        string
	nameserver string

	mu    sync.Mutex
	zones map[string]*zone
}

type zone struct {
	name   string
	serial uint32
	// agents holds each agent's records by agent name.
	agents map[string][]registry.Record
	// extra holds records the file carried with no agent marker.
	extra []dns.RR
}

// Open returns a Provider over dir, creating the directory and a file
// for each zone that has none. nameserver names the SOA and NS of a
// zone the provider creates; empty means ns.<zone>.
func Open(dir string, zones []string, nameserver string) (*Provider, error) {
	if dir == "" {
		return nil, errors.New("zonefile: a directory is required")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("zonefile: %w", err)
	}
	p := &Provider{dir: dir, nameserver: normalize(nameserver), zones: make(map[string]*zone)}
	for _, name := range zones {
		name = normalize(name)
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

// Dir is the directory the zone files are in.
func (p *Provider) Dir() string { return p.dir }

// Path is the file of the zone, whether or not it exists.
func (p *Provider) Path(zone string) string {
	return filepath.Join(p.dir, "db."+normalize(zone))
}

// HasZone implements registry.DNSProvider.
func (p *Provider) HasZone(ctx context.Context, name string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.zone(normalize(name))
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
	p.mu.Lock()
	defer p.mu.Unlock()
	z, err := p.held(zoneName)
	if err != nil {
		return err
	}
	if _, ok := z.agents[fqdn]; ok {
		return fmt.Errorf("%w: %s", registry.ErrRecordsExist, fqdn)
	}
	return p.commit(z, fqdn, records)
}

// Update implements registry.DNSProvider.
func (p *Provider) Update(ctx context.Context, zoneName, fqdn string, records []registry.Record) error {
	zoneName, fqdn, records, err := check(ctx, zoneName, fqdn, records)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	z, err := p.held(zoneName)
	if err != nil {
		return err
	}
	if _, ok := z.agents[fqdn]; !ok {
		return fmt.Errorf("%w: %s", registry.ErrNoRecords, fqdn)
	}
	return p.commit(z, fqdn, records)
}

// Remove implements registry.DNSProvider.
func (p *Provider) Remove(ctx context.Context, zoneName, fqdn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	zoneName, fqdn = normalize(zoneName), normalize(fqdn)
	p.mu.Lock()
	defer p.mu.Unlock()
	z, err := p.held(zoneName)
	if err != nil {
		return err
	}
	if _, ok := z.agents[fqdn]; !ok {
		return fmt.Errorf("%w: %s", registry.ErrNoRecords, fqdn)
	}
	return p.commit(z, fqdn, nil)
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

// render is the master file: SOA and NS, the records the file carried
// that are nobody's, then each agent's records with its marker.
func (p *Provider) render(z *zone, serial uint32, agents map[string][]registry.Record) ([]byte, error) {
	origin := dns.Fqdn(z.name)
	ns := dns.Fqdn(p.nameserver)
	if p.nameserver == "" {
		ns = "ns." + origin
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "$ORIGIN %s\n$TTL %d\n", origin, uint32(DefaultTTL/time.Second))
	soa := &dns.SOA{
		Hdr:     dns.RR_Header{Name: origin, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: apexTTL},
		Ns:      ns,
		Mbox:    "hostmaster." + origin,
		Serial:  serial,
		Refresh: 7200,
		Retry:   3600,
		Expire:  1209600,
		Minttl:  uint32(DefaultTTL / time.Second),
	}
	fmt.Fprintln(&b, soa.String())
	fmt.Fprintln(&b, (&dns.NS{Hdr: dns.RR_Header{Name: origin, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: apexTTL}, Ns: ns}).String())
	for _, rr := range z.extra {
		fmt.Fprintln(&b, rr.String())
	}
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

// load reads the zone's file: the SOA serial, each agent's records by
// their markers, and whatever else it carries.
func (p *Provider) load(name string) (*zone, error) {
	f, err := os.Open(p.Path(name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z := &zone{name: name, agents: make(map[string][]registry.Record)}
	zp := dns.NewZoneParser(f, dns.Fqdn(name), f.Name())
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		hdr := rr.Header()
		switch rr := rr.(type) {
		case *dns.SOA:
			z.serial = rr.Serial
			continue
		case *dns.NS:
			if normalize(hdr.Name) == name {
				continue
			}
		}
		comment := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(zp.Comment()), ";"))
		fqdn, ok := strings.CutPrefix(comment, agentMarker)
		if !ok {
			z.extra = append(z.extra, rr)
			continue
		}
		fqdn = normalize(fqdn)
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
	ttl := uint32(DefaultTTL / time.Second)
	if r.TTL > 0 {
		ttl = uint32(r.TTL / time.Second)
	}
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

// fromRR is the record as the registry handed it: a TXT's strings
// joined, any other type's data in presentation form.
func fromRR(rr dns.RR) registry.Record {
	hdr := rr.Header()
	r := registry.Record{
		Name: normalize(hdr.Name),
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

// check normalises the arguments of Publish and Update and refuses what
// no zone file could carry: a context that has ended, an agent that is
// not strictly under the zone, no records, or a record whose owner is
// not the agent's name or under it.
func check(ctx context.Context, zoneName, fqdn string, records []registry.Record) (string, string, []registry.Record, error) {
	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}
	zoneName, fqdn = normalize(zoneName), normalize(fqdn)
	if !strings.HasSuffix(fqdn, "."+zoneName) {
		return "", "", nil, fmt.Errorf("zonefile: %s is not under %s", fqdn, zoneName)
	}
	if len(records) == 0 {
		return "", "", nil, fmt.Errorf("zonefile: no records for %s", fqdn)
	}
	out := make([]registry.Record, len(records))
	for i, r := range records {
		r.Name = normalize(r.Name)
		if r.Name != fqdn && !strings.HasSuffix(r.Name, "."+fqdn) {
			return "", "", nil, fmt.Errorf("zonefile: record %s is not at or under %s", r.Name, fqdn)
		}
		r.Type = strings.ToUpper(r.Type)
		out[i] = r
	}
	return zoneName, fqdn, out, nil
}

// normalize lower-cases a DNS name and drops its trailing dot.
func normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
