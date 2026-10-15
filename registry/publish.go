package registry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// RecordPublisher is the Observer that keeps DNS in step with the
// registry: it publishes an agent's signed record when the agent enters
// PROVISIONING, republishes it on every later transition that leaves the
// agent live, and withdraws it when the agent is REVOKED or RETIRED. It
// runs after the transition has committed, on the request's goroutine,
// so a DNS API call never holds the store's transaction.
//
// A publish that fails is retried a few times and then logged; the
// transition stands, since the store is the source of truth and the next
// transition republishes. The status route reports what the registry
// intends to be published, not what DNS holds; an operator who sees the
// log line re-publishes by moving the agent, or by restarting a provider
// that rebuilds from the store. An outbox that retries in the background
// is the next step if a hosted provider turns out to fail often.
type RecordPublisher struct {
	// Registry builds and signs the record.
	Registry *Registry
	// DNS is where records go. Nil means a MemoryDNSProvider nobody else
	// reads, which is useless but safe.
	DNS DNSProvider
	// Logger receives one line per failed publish. Nil means slog.Default.
	Logger *slog.Logger
	// Attempts is how many times a publish is tried before it is given
	// up on. Zero means DefaultPublishAttempts.
	Attempts int
	// Backoff is the wait between attempts. Zero means
	// DefaultPublishBackoff.
	Backoff time.Duration
}

// Defaults of RecordPublisher: three quick attempts, enough to ride out
// a dropped connection, short enough to keep a request under a second.
const (
	DefaultPublishAttempts = 3
	DefaultPublishBackoff  = 200 * time.Millisecond
)

var _ Observer = (*RecordPublisher)(nil)

// Published reports whether the registry keeps a record published for an
// agent in the agent's state: from PROVISIONING until the agent ends. It
// is what the status route reports as dns_published. A self-managed
// agent's name is outside the managed zone, so the registry never
// publishes for it: the agent reads its signed record from the reference
// API and publishes it in its own zone.
func (a *Agent) Published() bool {
	if a.SelfManaged {
		return false
	}
	switch a.State {
	case StateProvisioning, StateVerifying, StateActive:
		return true
	default:
		return false
	}
}

// Observe implements Observer: the event's To state decides whether the
// record is published or withdrawn.
func (p *RecordPublisher) Observe(ctx context.Context, agent *Agent, event *Event) {
	if agent.SelfManaged {
		// Nothing of the agent's is in the managed zone to publish or
		// withdraw.
		return
	}
	var err error
	if agent.Published() {
		err = p.Publish(ctx, agent)
	} else {
		err = p.Withdraw(ctx, agent)
	}
	if err != nil {
		p.logger().ErrorContext(ctx, "publishing the agent's record failed; the transition stands and the next one republishes",
			"agent", agent.FQDN, "state", agent.State, "event", event.Type, "err", err)
	}
}

// Publish builds and signs the agent's record and publishes it, replacing
// the record the agent already has if there is one, with the retries the
// publisher is configured for.
func (p *RecordPublisher) Publish(ctx context.Context, agent *Agent) error {
	txt, err := p.Registry.RecordTXT(agent)
	if err != nil {
		return err
	}
	return p.retry(ctx, func() error {
		err := p.dns().PublishRecord(ctx, agent.FQDN, txt)
		if errors.Is(err, ErrAlreadyExists) {
			err = p.dns().UpdateRecord(ctx, agent.FQDN, txt)
		}
		return err
	})
}

// Withdraw removes the agent's record, with the retries the publisher is
// configured for. An agent with no record is already withdrawn.
func (p *RecordPublisher) Withdraw(ctx context.Context, agent *Agent) error {
	return p.retry(ctx, func() error {
		err := p.dns().RemoveRecord(ctx, agent.FQDN)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	})
}

// retry runs fn until it succeeds, the attempts are used up, or ctx ends.
func (p *RecordPublisher) retry(ctx context.Context, fn func() error) error {
	attempts := p.Attempts
	if attempts <= 0 {
		attempts = DefaultPublishAttempts
	}
	backoff := p.Backoff
	if backoff <= 0 {
		backoff = DefaultPublishBackoff
	}
	var err error
	for i := range attempts {
		if err = fn(); err == nil {
			return nil
		}
		if i == attempts-1 {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (after %d of %d attempts: %w)", ctx.Err(), i+1, attempts, err)
		case <-time.After(backoff):
		}
	}
	return fmt.Errorf("registry: after %d attempts: %w", attempts, err)
}

func (p *RecordPublisher) dns() DNSProvider {
	if p.DNS == nil {
		p.DNS = &MemoryDNSProvider{}
	}
	return p.DNS
}

func (p *RecordPublisher) logger() *slog.Logger {
	if p.Logger == nil {
		return slog.Default()
	}
	return p.Logger
}

// publishAllPage is how many agents PublishAll lists at a time.
const publishAllPage = 100

// PublishAll publishes the signed record of every agent whose state keeps
// one published, replacing whatever the provider holds for it, and
// withdraws nothing. It is the resync a provider that forgets its records
// on restart needs at start, so an agent registered before the restart is
// answered for again with no new transition; a provider that remembers
// gets the records it already has. One agent's failure does not stop the
// others; every failure is returned, joined. A cancelled context stops the
// walk.
func (r *Registry) PublishAll(ctx context.Context, dns DNSProvider) error {
	p := &RecordPublisher{Registry: r, DNS: dns}
	var errs []error
	after := ""
	for {
		agents, err := r.List(ctx, after, publishAllPage)
		if err != nil {
			return fmt.Errorf("registry: listing agents to publish: %w", err)
		}
		for _, a := range agents {
			if !a.Published() {
				continue
			}
			if err := p.Publish(ctx, a); err != nil {
				errs = append(errs, fmt.Errorf("publishing %s: %w", a.FQDN, err))
			}
		}
		if len(agents) < publishAllPage {
			return errors.Join(errs...)
		}
		after = agents[len(agents)-1].FQDN
	}
}
