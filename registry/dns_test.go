package registry_test

import (
	"context"
	"errors"
	"testing"

	"github.com/dnsid-ai/server/registry"
)

// TestMemoryDNSProviderRecord checks what the contract cannot see through
// the interface: the content a published record carries, as the local
// nameserver reads it back.
func TestMemoryDNSProviderRecord(t *testing.T) {
	ctx := t.Context()
	p := &registry.MemoryDNSProvider{}

	if _, ok := p.Record("agent.example.test"); ok {
		t.Fatal("Record before publish reports a record")
	}
	if err := p.PublishRecord(ctx, "agent.example.test", "v=dnsid1;one"); err != nil {
		t.Fatalf("PublishRecord: %v", err)
	}
	if got, ok := p.Record("agent.example.test"); !ok || got != "v=dnsid1;one" {
		t.Fatalf("Record after publish = %q, %v; want v=dnsid1;one, true", got, ok)
	}
	if err := p.UpdateRecord(ctx, "agent.example.test", "v=dnsid1;two"); err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	if got, ok := p.Record("agent.example.test"); !ok || got != "v=dnsid1;two" {
		t.Fatalf("Record after update = %q, %v; want v=dnsid1;two, true", got, ok)
	}
	if err := p.RemoveRecord(ctx, "agent.example.test"); err != nil {
		t.Fatalf("RemoveRecord: %v", err)
	}
	if got, ok := p.Record("agent.example.test"); ok {
		t.Fatalf("Record after remove = %q, true; want none", got)
	}
}

// TestMemoryDNSProviderNames pins that names are DNS names: case does not
// matter and a trailing dot is the same name without one.
func TestMemoryDNSProviderNames(t *testing.T) {
	ctx := t.Context()
	p := &registry.MemoryDNSProvider{}
	if err := p.PublishRecord(ctx, "Agent.Example.Test.", "v=dnsid1"); err != nil {
		t.Fatalf("PublishRecord: %v", err)
	}
	for _, name := range []string{"agent.example.test", "agent.example.test.", "AGENT.example.TEST"} {
		if got, ok := p.Record(name); !ok || got != "v=dnsid1" {
			t.Errorf("Record(%q) = %q, %v; want v=dnsid1, true", name, got, ok)
		}
	}
	if err := p.PublishRecord(ctx, "agent.example.test", "v=dnsid1"); !errors.Is(err, registry.ErrAlreadyExists) {
		t.Fatalf("PublishRecord(same name, different case) = %v, want ErrAlreadyExists", err)
	}
	if err := p.RemoveRecord(ctx, "AGENT.EXAMPLE.TEST"); err != nil {
		t.Fatalf("RemoveRecord(upper case): %v", err)
	}
	if _, ok := p.Record("agent.example.test"); ok {
		t.Fatal("record still present after remove by upper-case name")
	}
}

func TestMemoryDNSProviderCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := &registry.MemoryDNSProvider{}
	if err := p.PublishRecord(ctx, "agent.example.test", "v=dnsid1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("PublishRecord(cancelled) = %v, want context.Canceled", err)
	}
	if _, ok := p.Record("agent.example.test"); ok {
		t.Fatal("a cancelled publish stored a record")
	}
}
