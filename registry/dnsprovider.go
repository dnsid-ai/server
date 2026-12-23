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
	"errors"
	"time"
)

// ErrZoneNotHeld reports a publish or remove in a zone the provider does
// not hold.
var ErrZoneNotHeld = errors.New("registry: zone not held by the DNS provider")

// Record is one resource record the registry publishes for an agent: the
// owner name, the type as DNS spells it (TXT, A, CNAME), the TTL and the
// value in presentation form. A zero TTL leaves the choice to the
// provider, which may also replace a TTL it is given.
type Record struct {
	Name  string
	Type  string
	TTL   time.Duration
	Value string
}

// DNSProvider is the registry's publication seam, defined here because
// the registry is its consumer. It is the source of truth for zones: the
// registry asks it whether a zone exists and stores nothing about zones
// itself. The plugins under components/dns implement it; the
// contract in components/dns/dnsprovidertest tests exactly this comment.
//
// Names are DNS names, compared without regard to case or a trailing
// dot. An agent is at or under its zone: an agent at the zone apex has
// the zone's own name, and its address record then sits beside the SOA
// and NS. An agent's records are published and withdrawn together, so the
// methods take the agent's record set rather than single records. Every
// method honours its context: one called with a context that has already
// ended returns the context's error and changes nothing. Publish and
// Remove are idempotent: the registry repeats them until they succeed, so
// a call that finds DNS already as asked succeeds.
type DNSProvider interface {
	// HasZone reports whether the provider holds a zone of exactly that
	// name. It is a point lookup, never a walk of what the provider holds.
	HasZone(ctx context.Context, zone string) (bool, error)

	// Publish sets the agent's records in zone to records, replacing
	// whatever the agent at fqdn has, and succeeds when it has exactly
	// those already. It returns ErrZoneNotHeld for a zone the provider
	// does not hold, and another error for an fqdn outside zone, no
	// records, or a record whose owner is neither fqdn nor under it.
	Publish(ctx context.Context, zone, fqdn string, records []Record) error

	// Remove withdraws every record the agent has in zone, and succeeds
	// when it has none. It returns ErrZoneNotHeld for a zone the provider
	// does not hold.
	Remove(ctx context.Context, zone, fqdn string) error
}
