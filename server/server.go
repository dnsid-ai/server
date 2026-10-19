package server

import (
	"net/http"

	"github.com/dnsid-ai/server/server/generated"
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

var _ generated.StrictServerInterface = (*server)(nil)

// New returns the server's handler: a standard-library ServeMux with every
// route of the reference contract, plus whatever the options mount. Each
// contract route validates its request against the document before the
// handler runs; the routes the options mount are not touched.
func New(deps Deps, opts ...Option) http.Handler {
	s := &server{deps: deps, mux: http.NewServeMux()}
	strict := generated.NewStrictHandlerWithOptions(s, nil, generated.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  requestError,
		ResponseErrorHandlerFunc: responseError,
	})
	generated.HandlerWithOptions(strict, generated.StdHTTPServerOptions{
		BaseRouter:       s.mux,
		Middlewares:      []generated.MiddlewareFunc{requestValidator()},
		ErrorHandlerFunc: requestError,
	})
	for _, opt := range opts {
		opt(s)
	}
	return s.mux
}

// requestError answers a request whose parameters the generated wrapper
// could not bind or whose body the generated adapter could not decode.
func requestError(w http.ResponseWriter, _ *http.Request, err error) {
	writeJSON(w, http.StatusBadRequest, generated.ErrorResponse{Error: "bad_request", Message: err.Error()})
}

// responseError answers a request whose handler returned an error or
// whose response could not be written. The error is dropped: the server
// has no logger yet, and this is where it must be logged once the logging
// seam lands.
func responseError(w http.ResponseWriter, _ *http.Request, _ error) {
	writeJSON(w, http.StatusInternalServerError, generated.ErrorResponse{Error: "internal", Message: "internal error"})
}
