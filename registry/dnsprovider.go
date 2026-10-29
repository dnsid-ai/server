package registry

import (
	"context"
	"errors"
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
// itself. The plugins under components/dns implement it; the
// dnsprovidertest contract (step 11.1) tests exactly this comment.
//
// Names are DNS names, compared without regard to case or a trailing
// dot. An agent is at or under its zone: an agent at the zone apex has
// the zone's own name, and its address record then sits beside the SOA
// and NS. An agent's records are published and withdrawn together, so the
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
