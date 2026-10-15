// Package server is the HTTP surface of the Open DNSid Server.
//
// It translates requests into calls on the packages it is handed through
// Deps and writes the results back as JSON. It holds no domain logic; the
// composition root (cmd/dnsid-server) chooses the concrete values and hands
// them to New. The reference contract's routes, types and ServeMux
// registration are generated from api/openapi.yaml (ADR 0002); the
// handlers are the ServerInterface methods on the server struct. The
// OIDC issuer's discovery document and JWKS, the transparency log's read
// surface and the spec surface's documents are hand-written beside them.
// Every operation in the document no slice has landed yet answers 501. A
// host router in front of it all sends a request for a registered agent's
// own name to the agent's handlers, which serve the operational key JWKS
// there. A request for the entity's name goes to the entity key JWKS.
// Everything else is the API.
package server

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rsa"
	"log/slog"
	"net/http"
	"time"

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
	// embedded server with no fixed address. A deployed server sets it so
	// the issuer is the same whatever hostname a request arrives on.
	BaseURL string

	// HostedPort is the port of the ku and ek URLs, the documents on the
	// agents' and the entity's own names, when whatever terminates TLS for
	// those names listens on a port other than the scheme's. Empty means
	// none, the deployed case.
	HostedPort string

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
	// their records and the host their ek document is served on, in the
	// same form. Empty means the zone.
	Entity string

	// DNSProvider is where every agent's record is published: on
	// registration, again on every transition that leaves the agent live,
	// and withdrawn when the agent ends. Nil means a fresh
	// registry.MemoryDNSProvider nobody serves, which suits a test; the
	// local profile hands the one its nameserver reads.
	DNSProvider registry.DNSProvider

	// Observer is also told of every lifecycle event, after the record
	// has been published or withdrawn and the log entry, when there is
	// one, appended. Nil means no one else is told.
	Observer registry.Observer

	// Logger receives what the handlers have to say outside a response,
	// today a line per failed record publication. Nil means slog.Default.
	Logger *slog.Logger

	// EntityKey signs every agent's record; its public half is the one
	// key in the entity key JWKS. An Ed25519 key. Nil means the registry
	// generates one that lives as long as the handler, so records stop
	// verifying after a restart. cmd/dnsid-server loads one from the data
	// directory.
	EntityKey crypto.Signer

	// AllowSelfManaged lets an agent register on its own name, outside
	// the zone, hosting its own operational key for the registry to verify
	// against. False, the default, refuses such a registration with
	// self_managed_disabled.
	AllowSelfManaged bool

	// KeyFetcher reads a self-managed agent's operational key from the
	// agent's host when the agent answers its challenge. Nil means
	// registry.HTTPSKeyFetcher on the system roots; cmd/dnsid-server
	// builds one with --agent-ca-file and --self-managed-resolve.
	KeyFetcher registry.KeyFetcher

	// IssuerKey signs the tokens the OIDC issuer mints with RS256; its
	// public half is the one key in the issuer JWKS. Nil means New
	// generates a key that lives as long as the handler, so tokens stop
	// verifying after a restart. cmd/dnsid-server loads one from the data
	// directory.
	IssuerKey *rsa.PrivateKey

	// TokenLifetime is how long a token the OIDC issuer mints is valid,
	// the distance from its iat to its exp. Zero means fifteen minutes.
	TokenLifetime time.Duration

	// Log is the transparency log whose read surface (checkpoint, tiles,
	// entry bundles and policy) is served under LogPrefix. Nil means the
	// server has no log and serves none of those routes; cmd/dnsid-server
	// always opens one.
	Log Log

	// LogPrefix is the URL the log is published at, the prefix every
	// record's lr tag names, such as https://registry.example/log. Its
	// path is where the read surface is mounted. Empty means
	// <BaseURL>/log, which mounts at /log.
	LogPrefix string

	// LogWriter is the same log's write side, where the agents' lifecycle
	// entries are appended: the agent-signed ISSUANCE through the
	// tlog-write routes, and the REVOCATION and RETIREMENT the registry
	// signs itself on those transitions. Nil means nothing is appended:
	// the tlog-write routes answer 503 log_unavailable and transitions
	// are not logged. cmd/dnsid-server hands the one *tlog.Log to both
	// Log and LogWriter.
	LogWriter LogWriter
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
	deps      Deps
	mux       *http.ServeMux
	agentMux  *http.ServeMux
	entityMux *http.ServeMux
	issuer    *issuer
	registry  *registry.Registry
	entries   *logEntries
}

// New returns the server's handler. Outermost is the host router. A
// request whose Host is a registered agent's name goes to the agent's
// handlers on their own ServeMux. One for the entity's name goes to the
// entity key JWKS, and every other request to the API. The API is a
// standard-library ServeMux with every route of the reference contract
// registered from the document, the OIDC discovery and JWKS routes, the
// log's read routes and the status documents, plus whatever the options
// mount. It sits behind the auth middleware that guards /api/v1 and the
// role middleware that enforces the route table. The health, version,
// OIDC, log and status routes are outside /api/v1, so a relying party
// reads them without credentials.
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
	if deps.DNSProvider == nil {
		deps.DNSProvider = &registry.MemoryDNSProvider{}
	}
	s := &server{
		deps:      deps,
		mux:       http.NewServeMux(),
		agentMux:  http.NewServeMux(),
		entityMux: http.NewServeMux(),
		issuer:    newIssuer(deps),
		registry:  newRegistry(deps),
	}
	if deps.LogWriter != nil {
		s.entries = &logEntries{writer: deps.LogWriter, registry: s.registry, logger: cmp.Or(deps.Logger, slog.Default())}
	}
	// The publisher first, so DNS reflects the transition before the log
	// does; then the log; then whoever else wants to know.
	told := observers{&registry.RecordPublisher{Registry: s.registry, DNS: deps.DNSProvider, Logger: deps.Logger}}
	if s.entries != nil {
		told = append(told, s.entries)
	}
	if deps.Observer != nil {
		told = append(told, deps.Observer)
	}
	s.registry.Observer = told
	HandlerWithOptions(s, StdHTTPServerOptions{BaseRouter: s.mux, ErrorHandlerFunc: s.handleParamError})
	s.mux.HandleFunc("GET "+oidcDiscoveryPath, s.handleOIDCDiscovery)
	s.mux.HandleFunc("GET "+oidcJWKSPath, s.handleOIDCJWKS)
	s.mux.HandleFunc(statusPattern, s.handleStatus)
	s.agentMux.HandleFunc("GET "+registry.OperationalKeyPath, s.handleOperationalKey)
	s.entityMux.HandleFunc("GET "+registry.EntityKeyPath, s.handleEntityKey)
	if deps.Log != nil {
		s.registerLog(logPath(deps.LogPrefix))
	}
	baseHost, entityHost := baseHostName(deps.BaseURL), hostName(deps.Entity)
	if entityHost != "" && entityHost == baseHost {
		// The entity is reached at the base URL, which the router answers
		// as the API before it looks at the entity, so the ek document
		// must be on the API mux too.
		s.mux.HandleFunc("GET "+registry.EntityKeyPath, s.handleEntityKey)
	}
	for _, opt := range opts {
		opt(s)
	}
	return &hostRouter{
		baseHost:   baseHost,
		entityHost: entityHost,
		agents:     s.registry,
		agent:      s.agentMux,
		entity:     s.entityMux,
		api:        requireAuth(deps.Authenticator, requireRole(s.mux)),
	}
}

// newRegistry is the registry New builds over deps: the store, the zone,
// the entity and its key, and the hosting the record URLs derive from.
func newRegistry(deps Deps) *registry.Registry {
	hosting := registry.Hosting{BaseURL: deps.BaseURL, Port: deps.HostedPort, LogPrefix: deps.LogPrefix}
	if deps.Log != nil {
		hosting.LogScope = deps.Log.Scope()
	}
	return &registry.Registry{
		Store:      deps.Store,
		Zone:       deps.Zone,
		Entity:     deps.Entity,
		EntityKey:  deps.EntityKey,
		Hosting:    hosting,
		KeyFetcher: deps.KeyFetcher,
	}
}

// PublishAll publishes the record of every live agent in deps.Store into
// deps.DNSProvider, as the registry New builds from the same deps does
// on each agent's transitions. The composition root calls it before
// serving when the provider forgets its records on restart, as the memory
// provider does, so an agent registered before the restart is answered
// for again without a new transition or event. Every failure is returned,
// joined; the server still serves.
func PublishAll(ctx context.Context, deps Deps) error {
	if deps.Store == nil || deps.DNSProvider == nil {
		return nil
	}
	if deps.Entity == "" {
		deps.Entity = deps.Zone
	}
	return newRegistry(deps).PublishAll(ctx, deps.DNSProvider)
}

// observers tells each Observer in turn.
type observers []registry.Observer

func (o observers) Observe(ctx context.Context, agent *registry.Agent, event *registry.Event) {
	for _, obs := range o {
		obs.Observe(ctx, agent, event)
	}
}
