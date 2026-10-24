package registry

import (
	"context"
	"sync"
	"time"
)

// DefaultZoneCacheTTL is how long the registry keeps a provider's HasZone
// answer, positive or negative, when Options.ZoneCacheTTL is zero.
const DefaultZoneCacheTTL = time.Minute

// zoneCache keeps the provider's answers in memory for ttl, so a burst
// of registrations asks the provider once per zone. It is keyed by zone
// and stores nothing about providers.
type zoneCache struct {
	provider DNSProvider
	ttl      time.Duration
	now      func() time.Time
	mu       sync.Mutex
	entries  map[string]zoneEntry
}

type zoneEntry struct {
	held    bool
	expires time.Time
}

func newZoneCache(provider DNSProvider, ttl time.Duration, now func() time.Time) *zoneCache {
	return &zoneCache{provider: provider, ttl: ttl, now: now, entries: make(map[string]zoneEntry)}
}

// hasZone answers from the cache when it can, else asks the provider and
// keeps the answer. A provider error is returned and not cached.
func (c *zoneCache) hasZone(ctx context.Context, zone string) (bool, error) {
	now := c.now()
	c.mu.Lock()
	entry, ok := c.entries[zone]
	c.mu.Unlock()
	if ok && now.Before(entry.expires) {
		return entry.held, nil
	}
	held, err := c.provider.HasZone(ctx, zone)
	if err != nil {
		return false, err
	}
	c.mu.Lock()
	c.entries[zone] = zoneEntry{held: held, expires: now.Add(c.ttl)}
	c.mu.Unlock()
	return held, nil
}
