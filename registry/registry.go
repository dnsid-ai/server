// Package registry is the domain of the registry role: the agent, the
// transitions between its spec states, the errors a refused transition
// reports, the challenge an agent answers to prove it holds its key, the
// Registry that drives them, and the Store interface that keeps agents,
// which the sqlite package implements. The states and the
// revocation reason codes come from dnsid-go, so this package and every
// relying party share one vocabulary. It imports nothing else of this
// module.
package registry

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// DefaultChallengeTTL is how long a challenge can be answered when
// Options leaves it unset. Two days is long enough for an answer made by
// hand, with a key held somewhere slower than the registering process,
// and nothing re-issues a challenge yet, so an expired one is a dead end
// until step 5.2's cancel.
const DefaultChallengeTTL = 48 * time.Hour

// Options is what a Registry needs from its operator and, for tests, the
// clock and the randomness it would otherwise take from the system.
type Options struct {
	// Zone is the managed zone every managed agent is named under.
	// Required; stored in its normalised form.
	Zone string
	// Entity is the accountable entity, the gi of every record this
	// registry publishes. Empty means the zone.
	Entity string
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Rand is the source of nonces and assigned names. Nil means
	// crypto/rand.
	Rand io.Reader
	// ChallengeTTL is how long a challenge can be answered. Zero means
	// DefaultChallengeTTL.
	ChallengeTTL time.Duration
}

// Registry plays the registry role over a Store: it registers agents,
// issues their challenges and moves them through the lifecycle. The
// server translates HTTP into calls on it.
type Registry struct {
	store        Store
	zone         string
	entity       string
	now          func() time.Time
	rand         io.Reader
	challengeTTL time.Duration
}

// New returns a Registry over store for the zone and entity in opts. It
// returns an error when the zone is missing or either name is not a valid
// DNS name.
func New(store Store, opts Options) (*Registry, error) {
	if store == nil {
		return nil, errors.New("registry: a store is required")
	}
	if opts.Zone == "" {
		return nil, errors.New("registry: a managed zone is required")
	}
	zone, err := dnsid.NormalizeFQDN(opts.Zone)
	if err != nil {
		return nil, fmt.Errorf("registry: zone: %w", err)
	}
	entity := zone
	if opts.Entity != "" {
		if entity, err = dnsid.NormalizeFQDN(opts.Entity); err != nil {
			return nil, fmt.Errorf("registry: entity: %w", err)
		}
	}
	r := &Registry{
		store:        store,
		zone:         zone,
		entity:       entity,
		now:          opts.Now,
		rand:         opts.Rand,
		challengeTTL: opts.ChallengeTTL,
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.rand == nil {
		r.rand = rand.Reader
	}
	if r.challengeTTL == 0 {
		r.challengeTTL = DefaultChallengeTTL
	}
	return r, nil
}

// Zone is the managed zone, normalised.
func (r *Registry) Zone() string { return r.zone }

// Entity is the accountable entity, normalised.
func (r *Registry) Entity() string { return r.entity }
