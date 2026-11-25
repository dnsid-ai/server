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

package registry

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// The op label of the journal failure counter.
const (
	journalRead  = "read"
	journalWrite = "write"
)

// metrics are the registry's Prometheus metrics: a counter per failure
// the resume paths log, two gauges the resume pending process sets from
// the rows it leaves, and the time its last run ended.
type metrics struct {
	attemptFailures *prometheus.CounterVec
	journalFailures *prometheus.CounterVec
	pending         prometheus.Gauge
	oldestAge       prometheus.Gauge
	lastRun         prometheus.Gauge
}

func newMetrics() *metrics {
	m := &metrics{
		attemptFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dnsid_log_entry_attempt_failures_total",
			Help: "Failed attempts at a journaled log entry, by the entry's type.",
		}, []string{"type"}),
		journalFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dnsid_journal_failures_total",
			Help: "Reads and writes of the pending-entry journal that failed, by operation.",
		}, []string{"op"}),
		pending: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "dnsid_pending_log_entries",
			Help: "Entries still in the pending-entry journal after the last run of the resume pending process that read it.",
		}),
		oldestAge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "dnsid_pending_log_entry_oldest_age_seconds",
			Help: "Age of the oldest entry still in the journal after that run, 0 with none.",
		}),
		lastRun: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "dnsid_resume_pending_last_run_timestamp_seconds",
			Help: "When the last run of the resume pending process ended, failed or not, in Unix seconds; the registry's start before the first.",
		}),
	}
	// Both series exist at 0 from the start, so a rate sees the first failure.
	m.journalFailures.WithLabelValues(journalRead)
	m.journalFailures.WithLabelValues(journalWrite)
	return m
}

// setPending sets the two gauges from the rows a run left, at now.
func (m *metrics) setPending(left []*PendingEntry, now time.Time) {
	var oldest time.Duration
	for _, e := range left {
		oldest = max(oldest, now.Sub(e.MarkedAt))
	}
	m.pending.Set(float64(len(left)))
	m.oldestAge.Set(oldest.Seconds())
}

// setLastRun sets the last-run gauge to at.
func (m *metrics) setLastRun(at time.Time) {
	m.lastRun.Set(float64(at.UnixNano()) / 1e9)
}

// ProvideMetrics returns the registry's collectors, one per metric, for
// the server's Prometheus registry.
func (r *Registry) ProvideMetrics() []prometheus.Collector {
	return []prometheus.Collector{r.metrics.attemptFailures, r.metrics.journalFailures, r.metrics.pending, r.metrics.oldestAge, r.metrics.lastRun}
}
