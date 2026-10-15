// Package server is the HTTP surface of the Open DNSid Server.
//
// It translates requests into calls on the packages it is handed through
// Deps and writes the results back as JSON. It holds no domain logic; the
// composition root (cmd/dnsid-server) chooses the concrete values and hands
// them to New. The reference contract's routes, types and ServeMux
// registration are generated from api/openapi.yaml (ADR 0002); the
// handlers are the ServerInterface methods on the server struct. Today
// health and version are real, the OIDC issuer's discovery document and
// JWKS and the transparency log's read surface are hand-written beside
// them, and every other operation in the document answers 501 until its
// slice lands. A host router in front of it all sends a request for a
// registered agent's own name to the agent's handlers, which serve the
// documents the agent's record points at there: today the operational
// key JWKS.
package server

import (
	"crypto/rsa"
	"net/http"

	"github.com/dnsid-ai/server/registry"
)

// Deps are the concrete values the handlers call. Each later slice adds a
// field here as its surface lands; the composition root fills them in.
// Every field has a working default so the zero value serves.
type Deps struct {
	// Authenticator decides who each request under /api/v1 comes from.
	// Nil means nobody is authenticated and the whole of /api/v1 answers
	// 401; the local profile passes Anonymous.
	Authenticator Authenticator

	// BaseURL is the public origin this server is reached at, such as
	// https://registry.example: scheme and host, no path, no trailing
	// slash. It is the OIDC issuer, and every URL this server publishes
	// about itself derives from it. Empty means each response derives the
	// origin from the request's Host and scheme, which suits a test or an
	// embedded server with no fixed address; a deployed server sets it so
	// the issuer is the same whatever hostname a request arrives on.
	BaseURL string

	// Store keeps the agents and their challenges. Nil means a fresh
	// registry.MemoryStore, the local profile's store, which forgets
	// everything when the process exits.
	Store registry.Store

	// Zone is the one managed zone: every agent registered here gets a
	// name below it, in the form registry.NormalizeFQDN returns. Empty
	// means registration answers 503 zone_not_configured; every other
	// route still serves.
	Zone string

	// Entity is the accountable entity behind every agent, the gi tag of
	// their records, in the same form. Empty means the zone.
	Entity string

	// IssuerKey signs the tokens the OIDC issuer mints with RS256; its
	// public half is the one key in the issuer JWKS. Nil means New
	// generates a key that lives as long as the handler, so tokens stop
	// verifying after a restart. cmd/dnsid-server loads one from the data
	// directory.
	IssuerKey *rsa.PrivateKey

	// Log is the transparency log whose read surface (checkpoint, tiles,
	// entry bundles and policy) is served under LogPrefix. Nil means the
	// server has no log and serves none of those routes; cmd/dnsid-server
	// always opens one.
	Log Log

	// LogPrefix is the URL the log is published at, the prefix a record's
	// lr tag names, such as https://registry.example/log. Its path is
	// where the read surface is mounted. Empty means <BaseURL>/log, which
	// mounts at /log.
	LogPrefix string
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

// server holds the dependencies the handlers call and the muxes they are
// registered on. The handlers are its methods; the generated
// ServerInterface is what it implements.
type server struct {
	deps     Deps
	mux      *http.ServeMux
	agentMux *http.ServeMux
	issuer   issuer
	registry *registry.Registry
	// scheme is the scheme of every URL on an agent's own name.
	scheme string
}

// New returns the server's handler. Outermost is the host router: a
// request whose Host is a registered agent's name goes to the agent's
// handlers on their own ServeMux, and every other request to the API, a
// standard-library ServeMux with every route of the reference contract
// registered from the document, the OIDC discovery and JWKS routes and the
// log's read routes, plus whatever the options mount, behind the auth
// middleware that guards /api/v1 and the role middleware that enforces the
// route table. The health, version, OIDC and log routes are outside
// /api/v1, so a relying party reads them without credentials.
func New(deps Deps, opts ...Option) http.Handler {
	if deps.Authenticator == nil {
		deps.Authenticator = denyAll{}
	}
	if deps.Store == nil {
		deps.Store = &registry.MemoryStore{}
	}
	if deps.Entity == "" {
		deps.Entity = deps.Zone
	}
	s := &server{
		deps:     deps,
		mux:      http.NewServeMux(),
		agentMux: http.NewServeMux(),
		issuer:   newIssuer(deps),
		registry: &registry.Registry{Store: deps.Store, Zone: deps.Zone},
		scheme:   agentScheme(deps.BaseURL),
	}
	HandlerWithOptions(s, StdHTTPServerOptions{BaseRouter: s.mux, ErrorHandlerFunc: s.handleParamError})
	s.mux.HandleFunc("GET "+oidcDiscoveryPath, s.handleOIDCDiscovery)
	s.mux.HandleFunc("GET "+oidcJWKSPath, s.handleOIDCJWKS)
	s.agentMux.HandleFunc("GET "+operationalKeyPath, s.handleOperationalKey)
	if deps.Log != nil {
		s.registerLog(logPath(deps.LogPrefix))
	}
	for _, opt := range opts {
		opt(s)
	}
	return &hostRouter{
		baseHost: baseHostName(deps.BaseURL),
		agents:   s.registry,
		agent:    s.agentMux,
		api:      requireAuth(deps.Authenticator, requireRole(s.mux)),
	}
}
