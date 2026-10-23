package registry

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// ErrZoneNotHeld reports a publish, update or remove in a zone the
// provider does not hold.
var ErrZoneNotHeld = errors.New("registry: zone not held by the DNS provider")

// ErrRecordsExist reports a Publish for an agent that already has records.
var ErrRecordsExist = errors.New("registry: agent already has records")

// ErrNoRecords reports an Update or Remove for an agent that has none.
var ErrNoRecords = errors.New("registry: agent has no records")

// Record is one resource record the registry publishes for an agent: the
// owner name, the type as DNS spells it (TXT, A, CNAME), the TTL and the
// value in presentation form. A zero TTL leaves the choice to whatever
// serves the record.
type Record struct {
	Name  string
	Type  string
	TTL   time.Duration
	Value string
}

// DNSProvider is the registry's publication seam, defined here because
// the registry is its consumer. It is the source of truth for zones: the
// registry asks it whether a zone exists and stores nothing about zones
// itself. The memory provider implements it; the dnsprovidertest
// contract (step 11.1) tests exactly this comment.
//
// Names are DNS names, compared without regard to case or a trailing
// dot. An agent's records are published and withdrawn together, so the
// methods take the agent's record set rather than single records. Every
// method honours its context: one called with a context that has already
// ended returns the context's error and changes nothing.
type DNSProvider interface {
	// HasZone reports whether the provider holds a zone of exactly that
	// name. It is a point lookup, never a walk of what the provider holds.
	HasZone(ctx context.Context, zone string) (bool, error)

	// Publish adds the agent's records in zone. It returns ErrZoneNotHeld
	// for a zone the provider does not hold, and ErrRecordsExist, changing
	// nothing, when the agent at fqdn already has records.
	Publish(ctx context.Context, zone, fqdn string, records []Record) error

	// Update replaces the agent's records in zone with records. It returns
	// ErrZoneNotHeld for a zone the provider does not hold, and
	// ErrNoRecords, changing nothing, when the agent has none.
	Update(ctx context.Context, zone, fqdn string, records []Record) error

	// Remove withdraws every record the agent has in zone. It returns
	// ErrZoneNotHeld for a zone the provider does not hold, and
	// ErrNoRecords when the agent has none.
	Remove(ctx context.Context, zone, fqdn string) error
}

// MemoryDNSConfig is the memory plugin's dns block of the configuration
// file (ADR 0003). The composition root decodes the block into it.
type MemoryDNSConfig struct {
	// Zones are the zones the provider holds besides the configured zone,
	// which is always held.
	Zones []string `yaml:"zones"`
	// Listen is the address of the local nameserver that answers from the
	// provider's records, UDP and TCP. Empty means no nameserver.
	Listen string `yaml:"listen"`
}

// MemoryDNSProvider is the DNSProvider of the local profile: a set of
// zones given at construction and the records published into them, kept
// in memory. The dnsserver package answers queries from it. It is safe
// for concurrent use.
type MemoryDNSProvider struct {
	mu    sync.RWMutex
	zones map[string]struct{}
	// agents holds each agent's records by zone, then by agent name.
	agents map[string]map[string][]Record
	// names holds the records at each owner name, for lookups.
	names map[string][]Record
}

// NewMemoryDNSProvider returns a provider holding the given zones and no
// records.
func NewMemoryDNSProvider(zones ...string) *MemoryDNSProvider {
	p := &MemoryDNSProvider{
		zones:  make(map[string]struct{}, len(zones)),
		agents: make(map[string]map[string][]Record),
		names:  make(map[string][]Record),
	}
	for _, zone := range zones {
		p.zones[normalizeName(zone)] = struct{}{}
	}
	return p
}

// Zones lists the zones the provider holds, normalised and sorted.
func (p *MemoryDNSProvider) Zones() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return slices.Sorted(maps.Keys(p.zones))
}

// HasZone implements DNSProvider.
func (p *MemoryDNSProvider) HasZone(ctx context.Context, zone string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	_, ok := p.zones[normalizeName(zone)]
	return ok, nil
}

// Publish implements DNSProvider.
func (p *MemoryDNSProvider) Publish(ctx context.Context, zone, fqdn string, records []Record) error {
	zone, fqdn, records, err := p.check(ctx, zone, fqdn, records)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.zones[zone]; !ok {
		return fmt.Errorf("%w: %s", ErrZoneNotHeld, zone)
	}
	if _, ok := p.agents[zone][fqdn]; ok {
		return fmt.Errorf("%w: %s", ErrRecordsExist, fqdn)
	}
	p.set(zone, fqdn, records)
	return nil
}

// Update implements DNSProvider.
func (p *MemoryDNSProvider) Update(ctx context.Context, zone, fqdn string, records []Record) error {
	zone, fqdn, records, err := p.check(ctx, zone, fqdn, records)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.zones[zone]; !ok {
		return fmt.Errorf("%w: %s", ErrZoneNotHeld, zone)
	}
	if _, ok := p.agents[zone][fqdn]; !ok {
		return fmt.Errorf("%w: %s", ErrNoRecords, fqdn)
	}
	p.unset(zone, fqdn)
	p.set(zone, fqdn, records)
	return nil
}

// Remove implements DNSProvider.
func (p *MemoryDNSProvider) Remove(ctx context.Context, zone, fqdn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	zone, fqdn = normalizeName(zone), normalizeName(fqdn)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.zones[zone]; !ok {
		return fmt.Errorf("%w: %s", ErrZoneNotHeld, zone)
	}
	if _, ok := p.agents[zone][fqdn]; !ok {
		return fmt.Errorf("%w: %s", ErrNoRecords, fqdn)
	}
	p.unset(zone, fqdn)
	return nil
}

// Lookup returns the records at name, and whether the name exists: a name
// with records, a name with records below it, or a held zone's apex.
func (p *MemoryDNSProvider) Lookup(name string) (records []Record, exists bool) {
	name = normalizeName(name)
	p.mu.RLock()
	defer p.mu.RUnlock()
	if records, ok := p.names[name]; ok {
		return slices.Clone(records), true
	}
	if _, ok := p.zones[name]; ok {
		return nil, true
	}
	for owner := range p.names {
		if strings.HasSuffix(owner, "."+name) {
			return nil, true
		}
	}
	return nil, false
}

// ZoneOf returns the held zone that name is at or under, or "" when there
// is none; with nested zones it is the longest.
func (p *MemoryDNSProvider) ZoneOf(name string) string {
	name = normalizeName(name)
	p.mu.RLock()
	defer p.mu.RUnlock()
	for candidate := name; candidate != ""; {
		if _, ok := p.zones[candidate]; ok {
			return candidate
		}
		_, candidate, _ = strings.Cut(candidate, ".")
	}
	return ""
}

// check normalises the arguments of Publish and Update and refuses what
// no provider could store: a context that has ended, an agent that is
// not strictly under the zone, no records, or a record whose owner is
// not the agent's name or under it.
func (p *MemoryDNSProvider) check(ctx context.Context, zone, fqdn string, records []Record) (string, string, []Record, error) {
	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}
	zone, fqdn = normalizeName(zone), normalizeName(fqdn)
	if !strings.HasSuffix(fqdn, "."+zone) {
		return "", "", nil, fmt.Errorf("registry: %s is not under %s", fqdn, zone)
	}
	if len(records) == 0 {
		return "", "", nil, fmt.Errorf("registry: no records for %s", fqdn)
	}
	out := make([]Record, len(records))
	for i, r := range records {
		r.Name = normalizeName(r.Name)
		if r.Name != fqdn && !strings.HasSuffix(r.Name, "."+fqdn) {
			return "", "", nil, fmt.Errorf("registry: record %s is not at or under %s", r.Name, fqdn)
		}
		r.Type = strings.ToUpper(r.Type)
		out[i] = r
	}
	return zone, fqdn, out, nil
}

// set stores the agent's records; the caller holds the lock.
func (p *MemoryDNSProvider) set(zone, fqdn string, records []Record) {
	if p.agents[zone] == nil {
		p.agents[zone] = make(map[string][]Record)
	}
	p.agents[zone][fqdn] = records
	for _, r := range records {
		p.names[r.Name] = append(p.names[r.Name], r)
	}
}

// unset drops the agent's records; the caller holds the lock.
func (p *MemoryDNSProvider) unset(zone, fqdn string) {
	for _, r := range p.agents[zone][fqdn] {
		kept := slices.DeleteFunc(p.names[r.Name], func(x Record) bool { return x == r })
		if len(kept) == 0 {
			delete(p.names, r.Name)
		} else {
			p.names[r.Name] = kept
		}
	}
	delete(p.agents[zone], fqdn)
}

// normalizeName lower-cases a DNS name and drops its trailing dot. It
// checks nothing: a record's owner can carry a label, such as _dnsid,
// that a host name cannot.
func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
