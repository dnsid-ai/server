// Package server is the HTTP surface of the Open DNSid Server.
//
// It translates requests into calls on the packages it is handed through
// Deps and writes the results back as JSON. It holds no domain logic; the
// composition root (cmd/dnsid-server) chooses the concrete values and hands
// them to New.
package server

import (
	"net/http"
)

// Deps are the concrete values the handlers call. Each later slice adds a
// field here as its surface lands; the composition root fills them in.
type Deps struct{}

// Option adjusts the handler New builds.
type Option func(*mux)

// WithHandler mounts handler on the same ServeMux under pattern, using the
// ServeMux pattern syntax ("GET /path"). A program that imports the module
// uses it to add its own routes beside the registry's.
func WithHandler(pattern string, handler http.Handler) Option {
	return func(m *mux) {
		m.Handle(pattern, handler)
	}
}

// mux is the ServeMux the options act on.
type mux struct {
	*http.ServeMux
}

// New returns the server's handler: a standard-library ServeMux with the
// health and version routes, plus whatever the options mount.
func New(deps Deps, opts ...Option) http.Handler {
	m := &mux{ServeMux: http.NewServeMux()}
	m.HandleFunc("GET /health", handleHealth(deps))
	m.HandleFunc("GET /version", handleVersion)
	for _, opt := range opts {
		opt(m)
	}
	return m.ServeMux
}
