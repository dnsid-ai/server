package registry

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// DNSProvider publishes an agent's _dnsid TXT record into the managed
// zone. The registry is its only consumer: it publishes when an agent
// enters PROVISIONING, updates on every later transition and removes on
// RETIRED or REVOKED. The record content is built and signed elsewhere;
// here it is an opaque string.
//
// fqdn is the agent's name. The TXT record lives at _dnsid.<fqdn>; the
// provider derives that owner name itself. Names are DNS names: case does
// not matter and a trailing dot is ignored. A cancelled context is refused
// before anything is changed.
type DNSProvider interface {
	// PublishRecord creates the record for an agent that has none. It
	// returns ErrAlreadyExists when the agent already has one.
	PublishRecord(ctx context.Context, fqdn, record string) error
	// UpdateRecord replaces the content of an existing record. It returns
	// ErrNotFound when the agent has none.
	UpdateRecord(ctx context.Context, fqdn, record string) error
	// RemoveRecord deletes the record. It returns ErrNotFound when the
	// agent has none.
	RemoveRecord(ctx context.Context, fqdn string) error
}

// MemoryDNSProvider is the DNSProvider of the local profile: records kept
// in memory, served by the local nameserver, gone when the process exits.
// The zero value is ready to use and safe for concurrent use.
type MemoryDNSProvider struct {
	mu      sync.Mutex
	records map[string]string
}

var _ DNSProvider = (*MemoryDNSProvider)(nil)

// PublishRecord implements DNSProvider.
func (p *MemoryDNSProvider) PublishRecord(ctx context.Context, fqdn, record string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name := canonicalName(fqdn)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.records[name]; ok {
		return fmt.Errorf("registry: record for %s: %w", fqdn, ErrAlreadyExists)
	}
	if p.records == nil {
		p.records = make(map[string]string)
	}
	p.records[name] = record
	return nil
}

// UpdateRecord implements DNSProvider.
func (p *MemoryDNSProvider) UpdateRecord(ctx context.Context, fqdn, record string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name := canonicalName(fqdn)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.records[name]; !ok {
		return fmt.Errorf("registry: record for %s: %w", fqdn, ErrNotFound)
	}
	p.records[name] = record
	return nil
}

// RemoveRecord implements DNSProvider.
func (p *MemoryDNSProvider) RemoveRecord(ctx context.Context, fqdn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name := canonicalName(fqdn)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.records[name]; !ok {
		return fmt.Errorf("registry: record for %s: %w", fqdn, ErrNotFound)
	}
	delete(p.records, name)
	return nil
}

// Record returns the content published for the agent FQDN and whether
// there is one. It is how the local nameserver answers queries.
func (p *MemoryDNSProvider) Record(fqdn string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	record, ok := p.records[canonicalName(fqdn)]
	return record, ok
}

// canonicalName is the form a DNS name is keyed by: lower case, no
// trailing dot.
func canonicalName(fqdn string) string {
	return strings.ToLower(strings.TrimSuffix(fqdn, "."))
}
