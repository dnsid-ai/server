package registry_test

import (
	"testing"

	"github.com/dnsid-ai/server/dnsprovidertest"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/storetest"
)

func TestMemoryStore(t *testing.T) {
	storetest.Run(t, func(*testing.T) registry.Store {
		return &registry.MemoryStore{}
	})
}

func TestMemoryDNSProvider(t *testing.T) {
	dnsprovidertest.Run(t, func(*testing.T) registry.DNSProvider {
		return &registry.MemoryDNSProvider{}
	})
}
