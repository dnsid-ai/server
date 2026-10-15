package registry_test

import (
	"testing"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/storetest"
)

func TestMemoryStore(t *testing.T) {
	storetest.Run(t, func(*testing.T) registry.Store {
		return &registry.MemoryStore{}
	})
}
