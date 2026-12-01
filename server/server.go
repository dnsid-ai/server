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
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// Deps are the concrete values the handlers call. Each later slice adds a
// field here as its surface lands; the composition root fills them in.
type Deps struct {
	// Authenticator establishes the principal of every /v2 request
	// and every request to /metrics. Nil means no authenticator is
	// configured: the server then refuses them all with 401, which is the
	// deployment default.
	Authenticator Authenticator
	// Registry registers agents and drives them through the lifecycle,
	// and the agents it holds are what the host router routes by. A
	// server built without one answers the agent routes 500 and routes
	// every host to the API.
	Registry *registry.Registry
	// TransparencyLog is the log the read surface under the log path
	// serves. A server built without one answers those routes 503.
	TransparencyLog TransparencyLogReader
	// ErrorCodes is the error code the server answers for each kind of
	// refusal. The zero value is the default profile.
	ErrorCodes ErrorCodes
	// Logger receives one line for each request answered 500, and for a
	// submit answered 503 because the log did not answer. Nil means
	// slog.Default.
	Logger *slog.Logger
	// Metrics is the Prometheus registry the server counts its requests
	// on and serves at /metrics, behind the authenticator. New registers
	// http_requests_total and http_request_duration_seconds on it and
	// panics when it already holds either, so a registry serves one
	// handler. Nil means no counting and no route; /metrics still needs a
	// principal.
	Metrics *prometheus.Registry
	// MaxRequestBytes is the largest request body the server reads, on
	// every route. Zero means DefaultMaxRequestBytes. Past it, an
	// authenticated request on a contract route is answered 413, and a
	// handler WithHandler mounts gets *http.MaxBytesError from its read and
	// chooses its own answer.
	MaxRequestBytes int64
}

// DefaultMaxRequestBytes is the largest request body read when Deps sets
// none, far above any request the contract defines.
const DefaultMaxRequestBytes = 1 << 20

// Option adjusts the handler New builds.
type Option func(*server)

// WithHandler mounts handler on the API's ServeMux under pattern, using
// the ServeMux pattern syntax ("GET /path"), so a program that imports
// the module can add routes beside the registry's. Agent hosts never
// serve it.
func WithHandler(pattern string, handler http.Handler) Option {
	return func(s *server) {
		s.mux.Handle(pattern, handler)
	}
}

// server holds the dependencies the handlers call and the two muxes they
// are registered on: mux for the API and agents for an agent's host. The
// handlers are its methods.
type server struct {
	deps   Deps
	codes  ErrorCodes
	mux    *http.ServeMux
	agents *http.ServeMux
}

var _ generated.StrictServerInterface = (*server)(nil)

// New returns the server's handler: a registered agent's host reaches
// the agent's handlers, and every other host reaches the API, a ServeMux
// with every contract route, the entity key and status documents, the
// log's read surface, the metrics route, and whatever the options mount.
// Under /v2 and at /metrics a request needs a principal first, and a
// contract route is validated against the document before its handler
// runs. Every request body is capped at MaxRequestBytes, and with
// Metrics set, the whole handler counts every request.
func New(deps Deps, opts ...Option) http.Handler {
	if deps.Authenticator == nil {
		deps.Authenticator = denyAll{}
	}
	codes := deps.ErrorCodes
	codes.logger = cmp.Or(deps.Logger, slog.Default())
	s := &server{
		deps:  deps,
		codes: codes,
		mux:   http.NewServeMux(),
	}
	s.agents = s.newAgentMux()
	strict := generated.NewStrictHandlerWithOptions(s, []generated.StrictMiddlewareFunc{withRequest}, generated.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  codes.requestError,
		ResponseErrorHandlerFunc: codes.responseError,
	})
	generated.HandlerWithOptions(strict, generated.StdHTTPServerOptions{
		BaseRouter:       s.mux,
		Middlewares:      []generated.MiddlewareFunc{requestValidator(codes)},
		ErrorHandlerFunc: codes.requestError,
	})
	// The entity key and status documents are spec surface, hand-written
	// and outside /v2, so they are mounted here rather than generated,
	// and no principal guards them. Each is registered without a method so
	// that it answers 405 itself.
	s.mux.HandleFunc(registry.EntityKeyPath, s.entityKeyDocument)
	s.mux.HandleFunc(registry.StatusDocumentPath+"{fqdn}", s.statusService)
	s.mountTLog()
	s.mux.HandleFunc(apiPrefix, s.noRoute)
	s.mux.HandleFunc(apiPrefix+"/", s.noRoute)
	if deps.Metrics != nil {
		s.mux.Handle("GET "+metricsPath, metricsHandler(deps.Metrics))
	}
	for _, opt := range opts {
		opt(s)
	}
	h := requireAuth(deps.Authenticator, codes, s.mux)
	if deps.Registry != nil {
		h = &hostRouter{registry: deps.Registry, codes: codes, api: h, agent: s.agents}
	}
	if deps.Metrics != nil {
		h = newRequestMetrics(deps.Metrics).wrap(h)
	}
	// Outermost: it hands a copy of the request inward, and the metrics
	// read the route the mux sets on that copy.
	return http.MaxBytesHandler(h, cmp.Or(deps.MaxRequestBytes, DefaultMaxRequestBytes))
}

// requestKey is the context key withRequest stores the request under.
type requestKey struct{}

// withRequest puts the request into the context the strict handler runs
// with, which otherwise carries only the typed request object. A handler
// that answers with a URL of this server reads the origin the caller used
// from it through requestOrigin.
func withRequest(next generated.StrictHandlerFunc, _ string) generated.StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		return next(context.WithValue(ctx, requestKey{}, r), w, r, request)
	}
}

// requestOrigin returns the scheme and host the caller reached this
// server by, as "https://registry.example.com", for a URL in a response
// that points back here. The container never terminates TLS, so the
// scheme is https when the ingress in front says so in X-Forwarded-Proto,
// or when the connection itself is TLS, and http otherwise; the host is
// the request's. Empty when ctx carries no request.
func requestOrigin(ctx context.Context) string {
	r, ok := ctx.Value(requestKey{}).(*http.Request)
	if !ok || r.Host == "" {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ","); proto != "" {
		scheme = strings.TrimSpace(proto)
	}
	return scheme + "://" + r.Host
}

// routeMethods are the methods noRoute tries when it lists Allow.
var routeMethods = []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// noRoute answers a request under /v2 that no route takes in the
// contract's error shape: 405 method_not_allowed with Allow when the path
// has a route for another method, and 404 not_found otherwise.
func (s *server) noRoute(w http.ResponseWriter, r *http.Request) {
	var allow []string
	for _, method := range routeMethods {
		probe := r.Clone(r.Context())
		probe.Method = method
		if _, pattern := s.mux.Handler(probe); pattern != "" && pattern != apiPrefix && pattern != apiPrefix+"/" {
			allow = append(allow, method)
		}
	}
	if len(allow) == 0 {
		writeJSON(w, http.StatusNotFound, s.codes.body(keyNotFound, fmt.Sprintf("no route at %s", r.URL.Path)))
		return
	}
	slices.Sort(allow)
	w.Header().Set("Allow", strings.Join(allow, ", "))
	writeJSON(w, http.StatusMethodNotAllowed, s.codes.body(keyMethodNotAllowed,
		fmt.Sprintf("%s does not answer %s", r.URL.Path, r.Method)))
}
