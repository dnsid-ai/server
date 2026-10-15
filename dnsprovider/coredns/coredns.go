// Package coredns is the registry.DNSProvider that publishes _dnsid TXT
// records by writing an RFC 1035 zone file for the CoreDNS file plugin.
//
// The file is the state. Every change rewrites it whole, atomically, with
// the SOA serial bumped so CoreDNS reloads the zone; a provider opened on
// an existing file holds the records in it, so a restart keeps what was
// published. The SOA and NS records come from the configuration, never
// from the file, and the file holds nothing but them and the _dnsid TXT
// records: a file with any other record is refused on open, because a
// record this server did not write would be lost on the next rewrite.
package coredns

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dnsid-ai/server/registry"
)

// ErrOutsideZone is returned when an agent's name is not in the managed
// zone, so its record could not be served from this zone file.
var ErrOutsideZone = errors.New("coredns: name outside the managed zone")

// DefaultTTL is the TTL of a _dnsid TXT record when Config.TTL is zero.
const DefaultTTL = 60 * time.Second

// Config says where the zone file is and what zone it holds. ZoneFile and
// Zone are required; everything else has a default derived from Zone.
type Config struct {
	// ZoneFile is the path of the zone file. Its directory is created
	// when missing. CoreDNS must be given the directory, not the file:
	// every write replaces the file by rename, and a bind mount of the
	// file itself would keep pointing at the old one.
	ZoneFile string
	// Zone is the apex of the zone, the managed zone, such as
	// "agents.example". Every agent name must be at or under it.
	Zone string
	// TTL is the TTL of each _dnsid TXT record. Zero means DefaultTTL.
	TTL time.Duration
	// Nameservers are the NS records at the apex. The first is also the
	// SOA primary (MNAME). Empty means ns1.<zone>.
	Nameservers []string
	// Contact is the SOA responsible mailbox (RNAME) as a domain name,
	// hostmaster.<zone> by default; the first label is the local part.
	Contact string
}

// Provider is the DNSProvider over one zone file. Open returns one; it is
// safe for concurrent use.
type Provider struct {
	cfg     Config // normalised: names canonical, defaults filled in
	mu      sync.Mutex
	serial  uint32
	records map[string]string // canonical agent FQDN -> record
}

var _ registry.DNSProvider = (*Provider)(nil)

// Open validates cfg, reads the zone file if there is one and writes the
// file as the configuration says it should be, so that after Open the
// file holds the configured SOA and NS and every record it held before.
func Open(cfg Config) (*Provider, error) {
	cfg, err := normalise(cfg)
	if err != nil {
		return nil, err
	}
	p := &Provider{cfg: cfg, records: make(map[string]string)}
	data, err := os.ReadFile(cfg.ZoneFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(cfg.ZoneFile), 0o755); err != nil {
			return nil, fmt.Errorf("coredns: creating the zone file's directory: %w", err)
		}
	case err != nil:
		return nil, fmt.Errorf("coredns: reading the zone file: %w", err)
	default:
		z, err := parseZone(data, cfg.Zone)
		if err != nil {
			return nil, fmt.Errorf("coredns: zone file %s: %w", cfg.ZoneFile, err)
		}
		p.serial = z.serial
		p.records = z.records
	}
	if err := p.commit(p.records); err != nil {
		return nil, err
	}
	return p, nil
}

// PublishRecord implements registry.DNSProvider.
func (p *Provider) PublishRecord(ctx context.Context, fqdn, record string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name, err := p.agentName(fqdn)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.records[name]; ok {
		return fmt.Errorf("coredns: record for %s: %w", fqdn, registry.ErrAlreadyExists)
	}
	next := maps.Clone(p.records)
	next[name] = record
	return p.commit(next)
}

// UpdateRecord implements registry.DNSProvider.
func (p *Provider) UpdateRecord(ctx context.Context, fqdn, record string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name, err := p.agentName(fqdn)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.records[name]; !ok {
		return fmt.Errorf("coredns: record for %s: %w", fqdn, registry.ErrNotFound)
	}
	next := maps.Clone(p.records)
	next[name] = record
	return p.commit(next)
}

// RemoveRecord implements registry.DNSProvider.
func (p *Provider) RemoveRecord(ctx context.Context, fqdn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name, err := p.agentName(fqdn)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.records[name]; !ok {
		return fmt.Errorf("coredns: record for %s: %w", fqdn, registry.ErrNotFound)
	}
	next := maps.Clone(p.records)
	delete(next, name)
	return p.commit(next)
}

// Record returns the record published for the agent FQDN and whether
// there is one, as the file holds it.
func (p *Provider) Record(fqdn string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	record, ok := p.records[canonicalName(fqdn)]
	return record, ok
}

// agentName is the canonical form of an agent's name, refused with
// ErrOutsideZone when it is not at or under the zone.
func (p *Provider) agentName(fqdn string) (string, error) {
	name := canonicalName(fqdn)
	if name != p.cfg.Zone && !strings.HasSuffix(name, "."+p.cfg.Zone) {
		return "", fmt.Errorf("%w: %s is not under %s", ErrOutsideZone, fqdn, p.cfg.Zone)
	}
	return name, nil
}

// commit writes the file with records and the next serial and, once the
// file is in place, makes them the provider's state. The caller holds the
// mutex, or is Open. A failed write changes nothing.
func (p *Provider) commit(records map[string]string) error {
	serial := p.serial + 1
	if serial == 0 { // the serial is never 0: a zone at serial 0 is one that was never written
		serial = 1
	}
	if err := writeAtomically(p.cfg.ZoneFile, renderZone(p.cfg, serial, records)); err != nil {
		return err
	}
	p.serial = serial
	p.records = records
	return nil
}

// writeAtomically replaces the file at path with data: a temporary file in
// the same directory, synced, then renamed over the old one, so a reader
// sees either the whole old file or the whole new one.
func writeAtomically(path string, data []byte) (err error) {
	dir, base := filepath.Split(path)
	tmp, err := os.CreateTemp(dir, "."+base+".*.tmp")
	if err != nil {
		return fmt.Errorf("coredns: creating the temporary zone file: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp.Name()))
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return errors.Join(fmt.Errorf("coredns: writing the zone file: %w", err), tmp.Close())
	}
	// CreateTemp makes the file private to this user; the nameserver
	// reads the zone as another user, often in another container.
	if err := tmp.Chmod(0o644); err != nil {
		return errors.Join(fmt.Errorf("coredns: setting the zone file's mode: %w", err), tmp.Close())
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(fmt.Errorf("coredns: syncing the zone file: %w", err), tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("coredns: closing the zone file: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("coredns: replacing the zone file: %w", err)
	}
	return syncDir(dir)
}

// syncDir makes the rename durable: the directory entry is what a crash
// after the rename would lose without it.
func syncDir(dir string) error {
	if dir == "" {
		dir = "."
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("coredns: opening the zone file's directory: %w", err)
	}
	return errors.Join(d.Sync(), d.Close())
}

// normalise fills in the defaults and puts every name into canonical
// form, or says what is wrong with cfg.
func normalise(cfg Config) (Config, error) {
	if cfg.ZoneFile == "" {
		return cfg, errors.New("coredns: ZoneFile is required")
	}
	if cfg.Zone == "" {
		return cfg, errors.New("coredns: Zone is required")
	}
	cfg.Zone = canonicalName(cfg.Zone)
	if err := checkName(cfg.Zone); err != nil {
		return cfg, fmt.Errorf("coredns: Zone: %w", err)
	}
	switch {
	case cfg.TTL < 0:
		return cfg, fmt.Errorf("coredns: TTL %v is negative", cfg.TTL)
	case cfg.TTL == 0:
		cfg.TTL = DefaultTTL
	case cfg.TTL/time.Second > 1<<31-1:
		return cfg, fmt.Errorf("coredns: TTL %v is above the largest DNS TTL", cfg.TTL)
	}
	if len(cfg.Nameservers) == 0 {
		cfg.Nameservers = []string{"ns1." + cfg.Zone}
	}
	cfg.Nameservers = append([]string(nil), cfg.Nameservers...)
	for i, ns := range cfg.Nameservers {
		cfg.Nameservers[i] = canonicalName(ns)
		if err := checkName(cfg.Nameservers[i]); err != nil {
			return cfg, fmt.Errorf("coredns: Nameservers[%d]: %w", i, err)
		}
	}
	if cfg.Contact == "" {
		cfg.Contact = "hostmaster." + cfg.Zone
	}
	cfg.Contact = canonicalName(cfg.Contact)
	if err := checkName(cfg.Contact); err != nil {
		return cfg, fmt.Errorf("coredns: Contact: %w", err)
	}
	return cfg, nil
}

// checkName says whether name, already canonical, is one a zone file can
// carry unquoted: non-empty labels of letters, digits, hyphens and
// underscores, 63 bytes each, 253 in all.
func checkName(name string) error {
	if name == "" || len(name) > 253 {
		return fmt.Errorf("%q is not a DNS name", name)
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("%q is not a DNS name", name)
		}
		for i := range len(label) {
			c := label[i]
			switch {
			case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_':
			default:
				return fmt.Errorf("%q is not a DNS name", name)
			}
		}
	}
	return nil
}

// canonicalName is the form a DNS name is keyed by: lower case, no
// trailing dot.
func canonicalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
