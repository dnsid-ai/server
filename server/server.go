package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// Deps are the concrete values the handlers call. Each later slice adds a
// field here as its surface lands; the composition root fills them in.
type Deps struct {
	// Authenticator establishes the principal of every /api/v1 request.
	// Nil means no authenticator is configured: the server then refuses
	// every /api/v1 request with 401, which is the deployment default.
	Authenticator Authenticator
	// Registry registers agents and drives them through the lifecycle.
	// The agent routes need it; a server built without one answers them
	// 500, since there is nothing to answer with. The host router routes
	// by its managed zone; a server built without one has no zone and
	// routes every host to the API.
	Registry *registry.Registry
}

// Option adjusts the handler New builds.
type Option func(*server)

// WithHandler mounts handler on the API's ServeMux under pattern, using
// the ServeMux pattern syntax ("GET /path"). A program that imports the
// module uses it to add its own routes beside the registry's. The route
// is served on the API's hosts only, never on an agent's: the handlers
// an agent host serves are the server's own.
func WithHandler(pattern string, handler http.Handler) Option {
	return func(s *server) {
		s.mux.Handle(pattern, handler)
	}
}

// server holds the dependencies the handlers call and the muxes they are
// registered on: mux is the API's, with every route of the reference
// contract and whatever the options mount, and agents is the one a
// request on an agent's host reaches. The handlers are its methods;
// unimplemented answers 501 for every route of the contract no slice has
// landed yet.
type server struct {
	unimplemented
	deps   Deps
	mux    *http.ServeMux
	agents *http.ServeMux
}

var _ generated.StrictServerInterface = (*server)(nil)

// New returns the server's handler. It routes on the request's Host: a
// managed agent's name reaches the agent's own handlers, and every other
// host reaches the API, a standard-library ServeMux with every route of
// the reference contract plus whatever the options mount. On the API,
// every request under /api/v1, mounted or generated, needs a principal
// from the authenticator first, and each contract route then validates
// its request against the document before the handler runs; the routes
// the options mount are not validated. Agent hosts need no principal.
func New(deps Deps, opts ...Option) http.Handler {
	if deps.Authenticator == nil {
		deps.Authenticator = denyAll{}
	}
	s := &server{deps: deps, mux: http.NewServeMux(), agents: newAgentMux()}
	strict := generated.NewStrictHandlerWithOptions(s, []generated.StrictMiddlewareFunc{withRequest}, generated.StrictHTTPServerOptions{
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
	api := requireAuth(deps.Authenticator, s.mux)
	if deps.Registry == nil {
		return api
	}
	return &hostRouter{registry: deps.Registry, api: api, agent: s.agents}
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
