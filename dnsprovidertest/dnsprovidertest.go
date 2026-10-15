// Package dnsprovidertest is the contract every registry.DNSProvider
// honours. A provider's own tests call Run with a function that opens a
// fresh provider with no records, and the suite exercises publish, update
// and remove, the sentinel errors and context cancellation against it.
//
// The suite sees the provider only through the interface, so it checks
// that the three methods agree with each other about which records exist.
// What a published record looks like where it lands, in a zone file or a
// hosted zone, is the provider's own tests' job.
package dnsprovidertest

import (
	"context"
	"errors"
	"testing"

	"github.com/dnsid-ai/server/registry"
)

const (
	agentA = "a.example.test"
	agentB = "b.example.test"
)

// Run runs the provider contract against providers opened by open. Each
// subtest gets its own provider; open registers any cleanup it needs with
// t.
func Run(t *testing.T, open func(t *testing.T) registry.DNSProvider) {
	t.Helper()
	tests := []struct {
		name string
		run  func(t *testing.T, p registry.DNSProvider)
	}{
		{"publish then update", testPublishThenUpdate},
		{"publish twice is ErrAlreadyExists", testPublishTwice},
		{"update unpublished is ErrNotFound", testUpdateUnpublished},
		{"remove then update is ErrNotFound", testRemove},
		{"remove unpublished is ErrNotFound", testRemoveUnpublished},
		{"publish again after remove", testRepublish},
		{"agents do not share records", testPerAgent},
		{"cancelled context is refused", testCancelled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.run(t, open(t))
		})
	}
}

func testPublishThenUpdate(t *testing.T, p registry.DNSProvider) {
	ctx := t.Context()
	if err := p.PublishRecord(ctx, agentA, "v=dnsid1;one"); err != nil {
		t.Fatalf("PublishRecord: %v", err)
	}
	if err := p.UpdateRecord(ctx, agentA, "v=dnsid1;two"); err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	if err := p.UpdateRecord(ctx, agentA, "v=dnsid1;three"); err != nil {
		t.Fatalf("second UpdateRecord: %v", err)
	}
}

func testPublishTwice(t *testing.T, p registry.DNSProvider) {
	ctx := t.Context()
	mustPublish(t, p, agentA, "v=dnsid1;one")
	if err := p.PublishRecord(ctx, agentA, "v=dnsid1;two"); !errors.Is(err, registry.ErrAlreadyExists) {
		t.Fatalf("PublishRecord(again) = %v, want ErrAlreadyExists", err)
	}
	if err := p.UpdateRecord(ctx, agentA, "v=dnsid1;three"); err != nil {
		t.Fatalf("UpdateRecord after refused publish: %v; the first record should still be there", err)
	}
}

func testUpdateUnpublished(t *testing.T, p registry.DNSProvider) {
	ctx := t.Context()
	if err := p.UpdateRecord(ctx, agentA, "v=dnsid1"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("UpdateRecord(unpublished) = %v, want ErrNotFound", err)
	}
	if err := p.PublishRecord(ctx, agentA, "v=dnsid1"); err != nil {
		t.Fatalf("PublishRecord after refused update: %v; the update should have created nothing", err)
	}
}

func testRemove(t *testing.T, p registry.DNSProvider) {
	ctx := t.Context()
	mustPublish(t, p, agentA, "v=dnsid1")
	if err := p.RemoveRecord(ctx, agentA); err != nil {
		t.Fatalf("RemoveRecord: %v", err)
	}
	if err := p.UpdateRecord(ctx, agentA, "v=dnsid1;two"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("UpdateRecord(removed) = %v, want ErrNotFound", err)
	}
	if err := p.RemoveRecord(ctx, agentA); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("RemoveRecord(removed) = %v, want ErrNotFound", err)
	}
}

func testRemoveUnpublished(t *testing.T, p registry.DNSProvider) {
	if err := p.RemoveRecord(t.Context(), agentA); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("RemoveRecord(unpublished) = %v, want ErrNotFound", err)
	}
}

func testRepublish(t *testing.T, p registry.DNSProvider) {
	ctx := t.Context()
	mustPublish(t, p, agentA, "v=dnsid1;one")
	if err := p.RemoveRecord(ctx, agentA); err != nil {
		t.Fatalf("RemoveRecord: %v", err)
	}
	if err := p.PublishRecord(ctx, agentA, "v=dnsid1;two"); err != nil {
		t.Fatalf("PublishRecord after remove: %v", err)
	}
	if err := p.UpdateRecord(ctx, agentA, "v=dnsid1;three"); err != nil {
		t.Fatalf("UpdateRecord after republish: %v", err)
	}
}

func testPerAgent(t *testing.T, p registry.DNSProvider) {
	ctx := t.Context()
	mustPublish(t, p, agentA, "v=dnsid1;a")
	if err := p.UpdateRecord(ctx, agentB, "v=dnsid1;b"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("UpdateRecord(other agent) = %v, want ErrNotFound", err)
	}
	if err := p.RemoveRecord(ctx, agentB); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("RemoveRecord(other agent) = %v, want ErrNotFound", err)
	}
	mustPublish(t, p, agentB, "v=dnsid1;b")
	if err := p.RemoveRecord(ctx, agentB); err != nil {
		t.Fatalf("RemoveRecord(b): %v", err)
	}
	if err := p.UpdateRecord(ctx, agentA, "v=dnsid1;a2"); err != nil {
		t.Fatalf("UpdateRecord(a) after removing b: %v; a's record should be untouched", err)
	}
}

func testCancelled(t *testing.T, p registry.DNSProvider) {
	live := t.Context()
	cancelled, cancel := context.WithCancel(live)
	cancel()

	if err := p.PublishRecord(cancelled, agentA, "v=dnsid1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("PublishRecord(cancelled) = %v, want context.Canceled", err)
	}
	mustPublish(t, p, agentA, "v=dnsid1")

	if err := p.UpdateRecord(cancelled, agentA, "v=dnsid1;two"); !errors.Is(err, context.Canceled) {
		t.Fatalf("UpdateRecord(cancelled) = %v, want context.Canceled", err)
	}
	if err := p.RemoveRecord(cancelled, agentA); !errors.Is(err, context.Canceled) {
		t.Fatalf("RemoveRecord(cancelled) = %v, want context.Canceled", err)
	}
	if err := p.RemoveRecord(live, agentA); err != nil {
		t.Fatalf("RemoveRecord after cancelled calls: %v; the record should still be there", err)
	}
}

func mustPublish(t *testing.T, p registry.DNSProvider, fqdn, record string) {
	t.Helper()
	if err := p.PublishRecord(t.Context(), fqdn, record); err != nil {
		t.Fatalf("PublishRecord(%s): %v", fqdn, err)
	}
}
