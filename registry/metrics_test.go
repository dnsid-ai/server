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

package registry_test

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	"github.com/dnsid-ai/server/registry"
)

// TestProvideMetrics: the registry's collectors register on a fresh
// registry, one per metric, under the five dnsid_ names.
func TestProvideMetrics(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: "agents.example.test", DNSProvider: dnsmemory.New(0, "agents.example.test")})
	collectors := r.ProvideMetrics()
	reg := prometheus.NewRegistry()
	var names []string
	for _, c := range collectors {
		require.NoError(t, reg.Register(c))
		ch := make(chan *prometheus.Desc, 1)
		c.Describe(ch)
		desc := (<-ch).String()
		_, rest, _ := strings.Cut(desc, `fqName: "`)
		name, _, _ := strings.Cut(rest, `"`)
		names = append(names, name)
	}
	assert.ElementsMatch(t, []string{
		"dnsid_log_entry_attempt_failures_total",
		"dnsid_journal_failures_total",
		"dnsid_pending_log_entries",
		"dnsid_pending_log_entry_oldest_age_seconds",
		"dnsid_resume_pending_last_run_timestamp_seconds",
	}, names)
	t.Run("the journal series exist before a failure", func(t *testing.T) {
		n, err := testutil.GatherAndCount(reg, "dnsid_journal_failures_total")
		require.NoError(t, err)
		assert.Equal(t, 2, n, "read and write at 0, so a rate shows the first failure")
	})
	t.Run("twice is refused", func(t *testing.T) {
		for _, c := range collectors {
			assert.Error(t, reg.Register(c))
		}
	})
}
