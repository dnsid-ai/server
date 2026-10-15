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
type Deps struct {
	// Authenticator decides who each request under /api/v1 comes from.
	// Nil means nobody is authenticated and the whole of /api/v1 answers
	// 401; the local profile passes Anonymous.
	Authenticator Authenticator
}

// Option adjusts the handler New builds.
type Option func(*server)

// WithHandler mounts handler on the same ServeMux under pattern, using the
// ServeMux pattern syntax ("GET /path"). A program that imports the module
// uses it to add its own routes beside the registry's. A handler mounted
// under /api/v1 is behind the auth middleware like every other route there.
func WithHandler(pattern string, handler http.Handler) Option {
	return func(s *server) {
		s.mux.Handle(pattern, handler)
	}
}

// server holds the dependencies the handlers call and the mux they are
// registered on. The handlers are its methods.
type server struct {
	deps Deps
	mux  *http.ServeMux
}

// New returns the server's handler: a standard-library ServeMux with the
// health and version routes, plus whatever the options mount, behind the
// auth middleware that guards /api/v1.
func New(deps Deps, opts ...Option) http.Handler {
	if deps.Authenticator == nil {
		deps.Authenticator = denyAll{}
	}
	s := &server{deps: deps, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /version", s.handleVersion)
	for _, opt := range opts {
		opt(s)
	}
	return requireAuth(deps.Authenticator, s.mux)
}
