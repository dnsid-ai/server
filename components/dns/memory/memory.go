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

// Package memory is the DNS provider plugin that keeps a set of zones and
// the records published into them in the process, where nothing resolves
// them: the local profile's provider and the one tests use.
package memory

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/dnsid-ai/server/components/dns"
	"github.com/dnsid-ai/server/registry"
)

// Config is the memory plugin's dns block of the configuration file
// (ADR 0003). The composition root decodes the block into it.
type Config struct {
	dns.Config `yaml:",inline"`
}

// Provider is the registry.DNSProvider of the local profile and of
// tests: a set of zones given at construction and the records published
// into them, kept in memory where nothing resolves them. It is safe for
// concurrent use.
type Provider struct {
	ttl time.Duration

	mu    sync.RWMutex
	zones map[string]struct{}
	// agents holds each agent's records by zone, then by agent name.
	agents map[string]map[string][]registry.Record
	// names holds the records at each owner name, for Lookup.
	names map[string][]registry.Record
}

// New returns a provider holding the given zones and no records, which
// publishes every record with ttl; zero means dns.DefaultTTL.
func New(ttl time.Duration, zones ...string) *Provider {
	p := &Provider{
		ttl:    cmp.Or(ttl, dns.DefaultTTL),
		zones:  make(map[string]struct{}, len(zones)),
		agents: make(map[string]map[string][]registry.Record),
		names:  make(map[string][]registry.Record),
	}
	for _, zone := range zones {
		p.zones[dns.Normalize(zone)] = struct{}{}
	}
	return p
}

// ApplyLogger warns on logger that the records are published nowhere a
// resolver can see.
func (p *Provider) ApplyLogger(logger *slog.Logger) {
	logger.Warn("dns is memory: records are published nowhere a resolver can see")
}

// Zones lists the zones the provider holds, normalised and sorted.
func (p *Provider) Zones() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return slices.Sorted(maps.Keys(p.zones))
}

// HasZone implements registry.DNSProvider.
func (p *Provider) HasZone(ctx context.Context, zone string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	_, ok := p.zones[dns.Normalize(zone)]
	return ok, nil
}

// Publish implements registry.DNSProvider.
func (p *Provider) Publish(ctx context.Context, zone, fqdn string, records []registry.Record) error {
	zone, fqdn, records, err := dns.Check(ctx, zone, fqdn, records)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.zones[zone]; !ok {
		return fmt.Errorf("%w: %s", registry.ErrZoneNotHeld, zone)
	}
	for i := range records {
		records[i].TTL = p.ttl
	}
	p.unset(zone, fqdn)
	p.set(zone, fqdn, records)
	return nil
}

// Remove implements registry.DNSProvider.
func (p *Provider) Remove(ctx context.Context, zone, fqdn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	zone, fqdn = dns.Normalize(zone), dns.Normalize(fqdn)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.zones[zone]; !ok {
		return fmt.Errorf("%w: %s", registry.ErrZoneNotHeld, zone)
	}
	p.unset(zone, fqdn)
	return nil
}

// Lookup returns the records at the owner name, so a test can see what
// the registry published, or the context's error once it has ended.
func (p *Provider) Lookup(ctx context.Context, name string) ([]registry.Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return slices.Clone(p.names[dns.Normalize(name)]), nil
}

// set stores the agent's records; the caller holds the lock.
func (p *Provider) set(zone, fqdn string, records []registry.Record) {
	if p.agents[zone] == nil {
		p.agents[zone] = make(map[string][]registry.Record)
	}
	p.agents[zone][fqdn] = records
	for _, r := range records {
		p.names[r.Name] = append(p.names[r.Name], r)
	}
}

// unset drops the agent's records; the caller holds the lock.
func (p *Provider) unset(zone, fqdn string) {
	for _, r := range p.agents[zone][fqdn] {
		kept := slices.DeleteFunc(p.names[r.Name], func(x registry.Record) bool { return x == r })
		if len(kept) == 0 {
			delete(p.names, r.Name)
		} else {
			p.names[r.Name] = kept
		}
	}
	delete(p.agents[zone], fqdn)
}
