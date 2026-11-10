// Package components holds the hooks a plugin of any part may implement
// beside its part's interface; the plugins are in its subdirectories.
package components

import (
	"log/slog"

	"github.com/prometheus/client_golang/prometheus"
)

// LoggerApplier is the optional hook of a component that logs. serve
// hands it the server's logger once every part is built, before the
// server starts.
type LoggerApplier interface {
	ApplyLogger(*slog.Logger)
}

// MetricsProvider is the optional hook of a component that has metrics.
// serve registers what it returns on the server's Prometheus registry
// once every part is built, before the server starts; a collector the
// registry refuses, such as one repeating a registered name, fails the
// start. No element is nil.
type MetricsProvider interface {
	ProvideMetrics() []prometheus.Collector
}
