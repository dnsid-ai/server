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

package registry

import (
	"context"
	"hash/maphash"
	"time"

	"github.com/elastic/go-freelru"
)

// DefaultZoneCacheTTL is how long the registry keeps a provider's HasZone
// answer, positive or negative, when Options.ZoneCacheTTL is zero.
const DefaultZoneCacheTTL = time.Minute

// zoneCacheSize is how many zones the cache holds; past it the zone asked
// about least recently is dropped.
const zoneCacheSize = 1024

// zoneCache keeps the provider's answers in memory for the TTL, so a
// burst of registrations asks the provider once per zone. It is keyed
// by zone and stores nothing about providers.
type zoneCache struct {
	provider DNSProvider
	entries  *freelru.SyncedLRU[string, bool]
}

var zoneSeed = maphash.MakeSeed()

func hashZone(zone string) uint32 { return uint32(maphash.String(zoneSeed, zone)) }

func newZoneCache(provider DNSProvider, ttl time.Duration) (*zoneCache, error) {
	entries, err := freelru.NewSynced[string, bool](zoneCacheSize, hashZone)
	if err != nil {
		return nil, err
	}
	entries.SetLifetime(ttl)
	return &zoneCache{provider: provider, entries: entries}, nil
}

// hasZone answers from the cache when it can, else asks the provider and
// keeps the answer. A provider error is returned and not cached.
func (c *zoneCache) hasZone(ctx context.Context, zone string) (bool, error) {
	if held, ok := c.entries.Get(zone); ok {
		return held, nil
	}
	held, err := c.provider.HasZone(ctx, zone)
	if err != nil {
		return false, err
	}
	c.entries.Add(zone, held)
	return held, nil
}
