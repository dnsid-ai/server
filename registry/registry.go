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

// Package registry is the domain of the registry role: the agent, the
// transitions between its spec states, the errors a refused transition
// reports, the Registry that drives them, the event each transition
// emits to an optional EventSink, the Store interface that keeps agents,
// the DNSProvider interface the registry publishes through and the
// EntitySigner that signs its records, whose plugins are under
// components. The states and the revocation reason codes come from
// dnsid-go, so this package and every relying party share one
// vocabulary.
package registry

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// Options is what a Registry needs from its operator and, for tests, the
// clock and the randomness it would otherwise take from the system.
type Options struct {
	// Zone is the default managed zone: the one an agent that requested
	// no name is named under. Required; stored in its normalised form.
	Zone string
	// Entity is the accountable entity, the gi of every record this
	// registry publishes. Empty means the zone.
	Entity string
	// ExternalURL is the origin written into the records for the HTTP
	// endpoints directed at this server, the status document and the
	// log, such as https://registry.example.com; every agent's name also
	// resolves to its host. Empty means https://<zone>.
	ExternalURL string
	// Signer holds the entity key. Required.
	Signer EntitySigner
	// DNSProvider says which zones exist and publishes the records.
	// Required.
	DNSProvider DNSProvider
	// TransparencyLog is the transparency log every lifecycle entry is
	// appended to and every record's lr names. Required.
	TransparencyLog TransparencyLog
	// Journal keeps each log entry from before the store marks it until it
	// is finished. Nil means a MemoryJournal, lost at exit.
	Journal Journal
	// ZoneCacheTTL is how long the provider's HasZone answers are kept,
	// positive and negative, to the millisecond; under one, an answer is
	// gone by the next lookup. Zero means DefaultZoneCacheTTL.
	ZoneCacheTTL time.Duration
	// Events receives an event for every committed transition. Nil means
	// none: the registry keeps only the agent's current state.
	Events EventSink
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Rand is the source of assigned names. Nil means crypto/rand.
	Rand io.Reader
}

// Registry plays the registry role over a Store: it registers agents and
// moves them through the lifecycle. The server translates HTTP into calls
// on it.
type Registry struct {
	store       Store
	zone        string
	entity      string
	externalURL string
	signer      EntitySigner
	dns         DNSProvider
	tlog        TransparencyLog
	address     address
	zones       *zoneCache
	events      EventSink
	logger      *slog.Logger
	metrics     *metrics
	now         func() time.Time
	rand        io.Reader
	journal     Journal
	// running holds each agent whose log entry a call is journaling or
	// resuming, so two never run for one agent; release closes its channel.
	runningMu sync.Mutex
	running   map[string]chan struct{}
	// resumePendingSince is when the running ResumePending started, in Unix
	// ns, and 0 when none runs, so runs never overlap.
	resumePendingSince atomic.Int64
	resumeTimeout      time.Duration
	// logSize is the highest log size a Size, Find or Append has shown,
	// where a new entry's lookup may start without asking the log.
	logSize atomic.Uint64
	// acknowledged carries the agents whose entry a submit acknowledged,
	// for Run to append.
	acknowledged chan string
}

// New returns a Registry over store for the zone and entity in opts. It
// returns an error when the zone, the signer, the DNS provider or the
// transparency log is missing, either name is not a valid DNS name, the
// external URL is not an https origin, or the signer serves no key or
// cannot sign a probe that verifies against it.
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
	externalURL, err := ExternalOrigin(zone, opts.ExternalURL)
	if err != nil {
		return nil, fmt.Errorf("registry: external URL: %w", err)
	}
	signer := opts.Signer
	if signer == nil {
		return nil, errors.New("registry: a signer is required")
	}
	if opts.DNSProvider == nil {
		return nil, errors.New("registry: a DNS provider is required")
	}
	if opts.TransparencyLog == nil {
		return nil, errors.New("registry: a transparency log is required")
	}
	if signer.PublicJWK().IsZero() {
		return nil, errors.New("registry: entity key: the signer serves no key")
	}
	if err := checkSigner(signer); err != nil {
		return nil, err
	}
	addr, err := addressFor(externalURL)
	if err != nil {
		return nil, fmt.Errorf("registry: external URL: %w", err)
	}
	r := &Registry{
		store:       store,
		zone:        zone,
		entity:      entity,
		externalURL: externalURL,
		signer:      signer,
		dns:         opts.DNSProvider,
		tlog:        opts.TransparencyLog,
		address:     addr,
		events:      opts.Events,
		logger:      slog.Default(),
		metrics:     newMetrics(),
		now:         opts.Now,
		rand:        opts.Rand,
		journal:     opts.Journal,
		running:     map[string]chan struct{}{},
		// tessera's batch size, so one batch of acknowledgements fits.
		acknowledged: make(chan string, 256),
	}
	r.resumeTimeout = ResumeTimeout
	if r.journal == nil {
		r.journal = NewMemoryJournal()
	}
	if r.now == nil {
		r.now = time.Now
	}
	r.metrics.setLastRun(r.now())
	if r.rand == nil {
		r.rand = rand.Reader
	}
	if opts.ZoneCacheTTL < 0 {
		return nil, fmt.Errorf("registry: zone cache TTL %s is negative", opts.ZoneCacheTTL)
	}
	if r.zones, err = newZoneCache(r.dns, cmp.Or(opts.ZoneCacheTTL, DefaultZoneCacheTTL)); err != nil {
		return nil, fmt.Errorf("registry: zone cache: %w", err)
	}
	return r, nil
}

// Zone is the default managed zone, normalised: the one an assigned name
// goes under. A requested name may be under any zone the provider holds.
func (r *Registry) Zone() string { return r.zone }

// Entity is the accountable entity, normalised.
func (r *Registry) Entity() string { return r.entity }

// ExternalURL is the origin the API is served at, as "https://host", with
// no trailing slash.
func (r *Registry) ExternalURL() string { return r.externalURL }

// EntityKey is the entity's public key as the JWK the entity key
// document serves, with kid and alg.
func (r *Registry) EntityKey() PublicJWK { return r.signer.PublicJWK() }

// TransparencyLog is the transparency log.
func (r *Registry) TransparencyLog() TransparencyLog { return r.tlog }

// SigningKID is the kid of the entity key, the key that signs every
// record: what the record route reports and what a relying party
// matches the record's signature to in the entity key document.
func (r *Registry) SigningKID() string { return r.signer.PublicJWK().KID() }

// parseOrigin checks that raw is an absolute https URL with a host and
// nothing else, and returns it as "https://host"; http is refused because
// dnsid-go refuses a record whose su is not https. A trailing slash alone
// is allowed and dropped.
func parseOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("%q is not an https URL; the record's su and lr must be https", raw)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%q has no host", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("%q must not carry userinfo", raw)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return "", fmt.Errorf("%q must be an origin with no path, query or fragment", raw)
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

// signerProbe is the message New has the signer sign once.
var signerProbe = []byte("dnsid-server: entity signer check")

// checkSigner refuses a signer that cannot sign, or whose signature does
// not verify against the key it serves, before anything relies on it.
func checkSigner(signer EntitySigner) error {
	sig, err := signer.Sign(signerProbe)
	if err != nil {
		return fmt.Errorf("registry: entity key: the signer cannot sign: %w", err)
	}
	if !ed25519.Verify(signer.PublicJWK().Public(), signerProbe, sig) {
		return errors.New("registry: entity key: the signer's signature does not verify against its key")
	}
	return nil
}
