// Package server is the HTTP surface of the Open DNSid Server.
//
// It translates requests into calls on the packages it is handed through
// Deps and writes the results back as JSON. It holds no domain logic; the
// composition root (cmd/dnsid-server) chooses the concrete values and hands
// them to New.
//
// The reference contract is described by api/openapi.yaml. Its types, the
// ServerInterface and the route registration are generated from the
// document into openapi.gen.go (ADR 0002); the handlers are the methods of
// server that implement the interface. The spec surface is hand-written.
package server

import (
	"net/http"
)

// Deps are the concrete values the handlers call. Each later slice adds a
// field here as its surface lands; the composition root fills them in.
type Deps struct{}

// Option adjusts the handler New builds.
type Option func(*server)

// WithHandler mounts handler on the same ServeMux under pattern, using the
// ServeMux pattern syntax ("GET /path"). A program that imports the module
// uses it to add its own routes beside the registry's.
func WithHandler(pattern string, handler http.Handler) Option {
	return func(s *server) {
		s.mux.Handle(pattern, handler)
	}
}

// server holds the dependencies the handlers call and the mux they are
// registered on. The handlers are its methods; unimplemented answers 501
// for every route of the contract no slice has landed yet.
type server struct {
	unimplemented
	deps Deps
	mux  *http.ServeMux
}

var _ ServerInterface = (*server)(nil)

// New returns the server's handler: a standard-library ServeMux with every
// route of the reference contract, plus whatever the options mount.
func New(deps Deps, opts ...Option) http.Handler {
	s := &server{deps: deps, mux: http.NewServeMux()}
	HandlerWithOptions(s, StdHTTPServerOptions{
		BaseRouter:       s.mux,
		ErrorHandlerFunc: requestError,
	})
	for _, opt := range opts {
		opt(s)
	}
	return s.mux
}

// requestError answers a request whose parameters the generated wrapper
// could not bind.
func requestError(w http.ResponseWriter, _ *http.Request, err error) {
	writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "bad_request", Message: err.Error()})
}
