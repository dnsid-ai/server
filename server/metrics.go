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

package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// metricsPath is where the server serves Prometheus's text exposition,
// behind the authenticator as /v2 is.
const metricsPath = "/metrics"

// unmatchedRoute is the route label of a request no ServeMux pattern
// served: a 404, a 405 from the mux, a 401 or 403 from requireAuth, which
// answers before routing, or a CONNECT.
const unmatchedRoute = "unmatched"

// metricsHandler serves reg's exposition.
func metricsHandler(reg *prometheus.Registry) http.Handler {
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}

// requestMetrics counts every request the server answers, by method,
// route and status code.
type requestMetrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

// newRequestMetrics builds the two request metrics and registers them on
// reg, which must not hold them yet.
func newRequestMetrics(reg *prometheus.Registry) *requestMetrics {
	labels := []string{"method", "route", "status_code"}
	m := &requestMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Requests answered, by method, ServeMux pattern and status code.",
		}, labels),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "Time taken to answer a request, by method, ServeMux pattern and status code.",
			Buckets: prometheus.DefBuckets,
		}, labels),
	}
	reg.MustRegister(m.requests, m.duration)
	return m
}

// wrap returns next counting each request once it is answered. The mux
// sets the pattern that served a request on the request itself, so the
// route is read after next returns.
func (m *requestMetrics) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		labels := []string{methodLabel(r.Method), routeLabel(r), strconv.Itoa(sw.statusCode())}
		m.requests.WithLabelValues(labels...).Inc()
		m.duration.WithLabelValues(labels...).Observe(time.Since(start).Seconds())
	})
}

// methodLabel keeps the label's values bounded: a method outside the
// seven listed is "other".
func methodLabel(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	}
	return "other"
}

// routeLabel is the ServeMux pattern with its method removed, such as
// /v2/agent/{fqdn}/status, or unmatched when no pattern served the
// request. Every CONNECT is unmatched: the mux names a CONNECT's redirect
// by the request's path, which must never become a label.
func routeLabel(r *http.Request) string {
	if r.Pattern == "" || r.Method == http.MethodConnect {
		return unmatchedRoute
	}
	if _, path, ok := strings.Cut(r.Pattern, " "); ok {
		return path
	}
	return r.Pattern
}

// statusWriter records the status code the handler writes, and keeps
// Unwrap so http.ResponseController still reaches the writer it wraps.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// statusCode is the code written, 200 when the handler wrote none.
func (w *statusWriter) statusCode() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}
