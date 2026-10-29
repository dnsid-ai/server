package registry_test

import (
	"testing"

	"github.com/dnsid-ai/server/components/store/storetest"
	"github.com/dnsid-ai/server/registry"
)

func TestMemoryJournal(t *testing.T) {
	storetest.RunJournal(t, func() registry.Journal { return registry.NewMemoryJournal() })
}
