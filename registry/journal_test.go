package registry_test

import (
	"testing"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/storetest"
)

func TestMemoryJournal(t *testing.T) {
	storetest.RunJournal(t, func() registry.Journal { return registry.NewMemoryJournal() })
}
