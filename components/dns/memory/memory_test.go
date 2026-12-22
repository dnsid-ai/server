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

package memory_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/dnsid-ai/server/components/dns/dnsprovidertest"
	"github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/registry"
)

func txt(name, value string) registry.Record {
	return registry.Record{Name: name, Type: "TXT", TTL: time.Minute, Value: value}
}

func TestContract(t *testing.T) {
	dnsprovidertest.Run(t, func(t *testing.T, zones ...string) dnsprovidertest.Provider {
		return memory.New(zones...)
	})
}

func TestZones(t *testing.T) {
	p := memory.New("Agents.Example.Test.", "other.example.test")
	assert.Equal(t, []string{"agents.example.test", "other.example.test"}, p.Zones(), "zones are normalised and sorted")
}

func TestConcurrentUse(t *testing.T) {
	p := memory.New("agents.example.test")
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		fqdn := string(rune('a'+i)) + ".agents.example.test"
		wg.Add(1)
		go func() {
			defer wg.Done()
			records := []registry.Record{txt("_dnsid."+fqdn, "v=1")}
			assert.NoError(t, p.Publish(ctx, "agents.example.test", fqdn, records))
			assert.NoError(t, p.Publish(ctx, "agents.example.test", fqdn, records))
			_, err := p.Lookup(ctx, "_dnsid."+fqdn)
			assert.NoError(t, err)
			_, err = p.HasZone(ctx, "agents.example.test")
			assert.NoError(t, err)
			assert.NoError(t, p.Remove(ctx, "agents.example.test", fqdn))
		}()
	}
	wg.Wait()
}
