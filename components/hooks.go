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
