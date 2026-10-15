package registry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// flakyDNS is a MemoryDNSProvider whose writes fail the first failures
// times, and always when failures is negative.
type flakyDNS struct {
	MemoryDNSProvider
	failures int
	calls    int
}

func (f *flakyDNS) fail() error {
	f.calls++
	if f.failures < 0 || f.calls <= f.failures {
		return errors.New("dns api down")
	}
	return nil
}

func (f *flakyDNS) PublishRecord(ctx context.Context, fqdn, record string) error {
	if err := f.fail(); err != nil {
		return err
	}
	return f.MemoryDNSProvider.PublishRecord(ctx, fqdn, record)
}

func (f *flakyDNS) UpdateRecord(ctx context.Context, fqdn, record string) error {
	if err := f.fail(); err != nil {
		return err
	}
	return f.MemoryDNSProvider.UpdateRecord(ctx, fqdn, record)
}

func (f *flakyDNS) RemoveRecord(ctx context.Context, fqdn string) error {
	if err := f.fail(); err != nil {
		return err
	}
	return f.MemoryDNSProvider.RemoveRecord(ctx, fqdn)
}

// publishingRegistry is a registry whose Observer publishes into dns.
func publishingRegistry(t *testing.T, dns DNSProvider, logs *bytes.Buffer) *Registry {
	t.Helper()
	r := newRegistry(t)
	r.Observer = &RecordPublisher{Registry: r, DNS: dns, Logger: slog.New(slog.NewTextHandler(logs, nil)), Backoff: time.Millisecond}
	return r
}

// TestPublishOnTransitions follows an agent through its life and checks
// the provider after each move: the signed record appears on
// registration, is still there (republished) after the challenge, and is
// gone after revocation; a retired agent's record is withdrawn too, and
// every way of revoking withdraws it.
func TestPublishOnTransitions(t *testing.T) {
	t.Run("register, answer, revoke", func(t *testing.T) {
		dns := &MemoryDNSProvider{}
		var logs bytes.Buffer
		r := publishingRegistry(t, dns, &logs)
		priv, key := ed25519JWK(t)
		agent, challenge, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
		if err != nil {
			t.Fatal(err)
		}
		want, err := r.RecordTXT(agent)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := dns.Record(agent.FQDN); !ok || got != want {
			t.Fatalf("after register: record %q, %v; want %q", got, ok, want)
		}
		if !agent.Published() {
			t.Fatal("a PROVISIONING agent is not reported published")
		}

		if _, err := r.AnswerChallenge(t.Context(), agent.FQDN, challenge.Nonce, signWith(priv, challenge.Nonce)); err != nil {
			t.Fatal(err)
		}
		if got, ok := dns.Record(agent.FQDN); !ok || got != want {
			t.Fatalf("after the challenge: record %q, %v; want %q republished", got, ok, want)
		}

		active, err := r.Revoke(t.Context(), agent.FQDN, ReasonKeyCompromise, "operator")
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := dns.Record(agent.FQDN); ok {
			t.Fatal("after revocation the record is still published")
		}
		if active.Published() {
			t.Fatal("a REVOKED agent is reported published")
		}
		if logs.Len() != 0 {
			t.Fatalf("unexpected log lines:\n%s", logs.String())
		}
	})

	ends := map[string]func(r *Registry, fqdn string) error{
		"cancel": func(r *Registry, fqdn string) error {
			_, err := r.Cancel(context.Background(), fqdn, "operator")
			return err
		},
		"reject": func(r *Registry, fqdn string) error {
			_, err := r.Reject(context.Background(), fqdn, "operator")
			return err
		},
	}
	for name, end := range ends {
		t.Run(name+" withdraws", func(t *testing.T) {
			dns := &MemoryDNSProvider{}
			r := publishingRegistry(t, dns, &bytes.Buffer{})
			_, key := ed25519JWK(t)
			agent, _, err := r.Register(t.Context(), Registration{Name: "bob", OperationalKey: key})
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := dns.Record(agent.FQDN); !ok {
				t.Fatal("not published on registration")
			}
			if err := end(r, agent.FQDN); err != nil {
				t.Fatal(err)
			}
			if _, ok := dns.Record(agent.FQDN); ok {
				t.Fatal("the record is still published")
			}
		})
	}

	t.Run("retire withdraws", func(t *testing.T) {
		dns := &MemoryDNSProvider{}
		r := publishingRegistry(t, dns, &bytes.Buffer{})
		priv, key := ed25519JWK(t)
		agent, challenge, err := r.Register(t.Context(), Registration{Name: "carol", OperationalKey: key})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.AnswerChallenge(t.Context(), agent.FQDN, challenge.Nonce, signWith(priv, challenge.Nonce)); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Retire(t.Context(), agent.FQDN, "operator"); err != nil {
			t.Fatal(err)
		}
		if _, ok := dns.Record(agent.FQDN); ok {
			t.Fatal("a retired agent's record is still published")
		}
	})
}

// TestPublishRetriesAndLogs checks the failure policy: a provider that
// fails once is retried and the record lands; one that always fails is
// given up on after the attempts, the failure is logged with the agent
// and the event, and the transition stands; a record missing at
// republish time is published rather than reported absent.
func TestPublishRetriesAndLogs(t *testing.T) {
	t.Run("transient failure", func(t *testing.T) {
		dns := &flakyDNS{failures: 1}
		var logs bytes.Buffer
		r := publishingRegistry(t, dns, &logs)
		_, key := ed25519JWK(t)
		agent, _, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := dns.Record(agent.FQDN); !ok || dns.calls != 2 || logs.Len() != 0 {
			t.Fatalf("record published %v after %d calls, logs %q; want published on the second call with nothing logged", ok, dns.calls, logs.String())
		}
	})

	t.Run("lasting failure", func(t *testing.T) {
		dns := &flakyDNS{failures: -1}
		var logs bytes.Buffer
		r := publishingRegistry(t, dns, &logs)
		r.Observer.(*RecordPublisher).Attempts = 2
		_, key := ed25519JWK(t)
		agent, _, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
		if err != nil {
			t.Fatalf("Register failed with the DNS down: %v; the transition must stand", err)
		}
		stored, _, err := r.Lookup(t.Context(), agent.FQDN)
		if err != nil || stored.State != StateProvisioning {
			t.Fatalf("stored agent = %+v, %v; want PROVISIONING", stored, err)
		}
		if dns.calls != 2 {
			t.Fatalf("calls = %d, want the 2 configured attempts", dns.calls)
		}
		line := logs.String()
		if !strings.Contains(line, "level=ERROR") || !strings.Contains(line, "agent="+agent.FQDN) || !strings.Contains(line, "event=REGISTRATION") || !strings.Contains(line, "dns api down") {
			t.Fatalf("log line %q lacks the level, agent, event or cause", line)
		}
	})

	t.Run("republish publishes a missing record", func(t *testing.T) {
		dns := &MemoryDNSProvider{}
		r := publishingRegistry(t, dns, &bytes.Buffer{})
		priv, key := ed25519JWK(t)
		agent, challenge, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
		if err != nil {
			t.Fatal(err)
		}
		if err := dns.RemoveRecord(t.Context(), agent.FQDN); err != nil {
			t.Fatal(err)
		}
		if _, err := r.AnswerChallenge(t.Context(), agent.FQDN, challenge.Nonce, signWith(priv, challenge.Nonce)); err != nil {
			t.Fatal(err)
		}
		if _, ok := dns.Record(agent.FQDN); !ok {
			t.Fatal("the missing record was not published on the next transition")
		}
	})

	t.Run("withdraw of an absent record is fine", func(t *testing.T) {
		dns := &flakyDNS{}
		var logs bytes.Buffer
		r := publishingRegistry(t, dns, &logs)
		_, key := ed25519JWK(t)
		agent, _, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
		if err != nil {
			t.Fatal(err)
		}
		if err := dns.MemoryDNSProvider.RemoveRecord(t.Context(), agent.FQDN); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Cancel(t.Context(), agent.FQDN, "operator"); err != nil {
			t.Fatal(err)
		}
		if logs.Len() != 0 {
			t.Fatalf("withdrawing an absent record was logged as a failure:\n%s", logs.String())
		}
	})

	t.Run("cancelled context stops the retries", func(t *testing.T) {
		dns := &flakyDNS{failures: -1}
		p := &RecordPublisher{Registry: newRegistry(t), DNS: dns, Backoff: time.Hour, Attempts: 5}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err := p.Withdraw(ctx, &Agent{FQDN: "alice.agents.example.test"})
		if !errors.Is(err, context.Canceled) || dns.calls != 1 {
			t.Fatalf("Withdraw = %v after %d calls; want context.Canceled after one", err, dns.calls)
		}
	})
}

// signWith is the agent's challenge answer under its Ed25519 key.
func signWith(priv ed25519.PrivateKey, nonce string) []byte {
	return ed25519.Sign(priv, []byte(nonce))
}

// TestPublishAll is the start-time resync: a provider that has forgotten
// its records gets one for every live agent, with the same content the
// transitions published, none for an agent that has ended, and a stale
// record it still holds is replaced.
func TestPublishAll(t *testing.T) {
	r := publishingRegistry(t, &MemoryDNSProvider{}, &bytes.Buffer{})
	_, key := ed25519JWK(t)
	provisioning, _, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
	if err != nil {
		t.Fatal(err)
	}
	priv, key2 := ed25519JWK(t)
	active, challenge, err := r.Register(t.Context(), Registration{Name: "bob", OperationalKey: key2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.AnswerChallenge(t.Context(), active.FQDN, challenge.Nonce, signWith(priv, challenge.Nonce)); err != nil {
		t.Fatal(err)
	}
	_, key3 := ed25519JWK(t)
	revoked, _, err := r.Register(t.Context(), Registration{Name: "carol", OperationalKey: key3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Revoke(t.Context(), revoked.FQDN, ReasonKeyCompromise, "operator"); err != nil {
		t.Fatal(err)
	}

	// A provider restarted empty, except for one stale record.
	fresh := &MemoryDNSProvider{}
	if err := fresh.PublishRecord(t.Context(), active.FQDN, "stale"); err != nil {
		t.Fatal(err)
	}
	if err := r.PublishAll(t.Context(), fresh); err != nil {
		t.Fatalf("PublishAll: %v", err)
	}
	for _, fqdn := range []string{provisioning.FQDN, active.FQDN} {
		agent, _, err := r.Lookup(t.Context(), fqdn)
		if err != nil {
			t.Fatal(err)
		}
		want, err := r.RecordTXT(agent)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := fresh.Record(fqdn); !ok || got != want {
			t.Errorf("%s: record %q, %v; want %q", fqdn, got, ok, want)
		}
	}
	if _, ok := fresh.Record(revoked.FQDN); ok {
		t.Errorf("%s: a revoked agent got a record", revoked.FQDN)
	}

	t.Run("one failure does not stop the others", func(t *testing.T) {
		dns := &refusingDNS{refuse: provisioning.FQDN}
		err := r.PublishAll(t.Context(), dns)
		if err == nil || !strings.Contains(err.Error(), provisioning.FQDN) {
			t.Fatalf("PublishAll returned %v, want an error naming %s", err, provisioning.FQDN)
		}
		if _, ok := dns.Record(active.FQDN); !ok {
			t.Fatalf("%s was not published because %s failed", active.FQDN, provisioning.FQDN)
		}
	})
}

// refusingDNS is a MemoryDNSProvider that refuses every write for one
// name.
type refusingDNS struct {
	MemoryDNSProvider
	refuse string
}

func (d *refusingDNS) PublishRecord(ctx context.Context, fqdn, record string) error {
	if fqdn == d.refuse {
		return errors.New("refused")
	}
	return d.MemoryDNSProvider.PublishRecord(ctx, fqdn, record)
}
