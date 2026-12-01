# Open DNSid Server: design document

The design as it stood before the first line of code, in October 2026. It records what the server is, who it is for, how a larger service attaches to it, and the trade-offs weighed on the way. It is kept so the reasoning behind the shape stays readable; it is not the description of the code.

## Status

The documents beside this one are current where they disagree with it. The body below is left as written on purpose; corrections go in this list, not in the sections. The decisions taken since this was written:

- The module path is `github.com/dnsid-ai/server`, the binary `dnsid-server`, the image `ghcr.io/dnsid-ai/dnsid-server` (section 5.2 below was left open).
- The server is built here first, as its own project; nothing is extracted from an existing codebase. Registration publishes the record before proof of key possession ([ADR 0001](adr/0001-publish-before-proof.md)).
- The router is the standard library's `http.ServeMux`, the third option in 6.10, not chi. The reference contract is generated from an OpenAPI document ([ADR 0002](adr/0002-openapi-generated-reference-contract.md)).
- The server is configured from one YAML file with a block per replaceable part ([ADR 0003](adr/0003-configuration-file-per-seam.md)); the `--store` flag and the profile flags this document names do not exist.
- The registry's states are the specification's: PENDING, PROVISIONING, VERIFYING, ACTIVE, RETIRED, REVOKED. The API's `status` field keeps the SDK's names (READY, VERIFICATION) and `protocolStatus` carries the spec state. See the implementation plan.
- The vocabulary is [GLOSSARY.md](../GLOSSARY.md): a *replaceable part* is an interface the server consumes with a working default, and a *plugin* is one implementation of it. This document says "seam" for the first and "open default" for the second.
- The developer environment, `dnsid-devenv`, and the conformance runner, `dnsid-conformance`, are binaries in this module (6.2 decided). The package map is [architecture.md](architecture.md); the `api` package there is the generated contract and the HTTP package is `server`.
- The memory store is the SQLite store opened at `:memory:`, not a separate implementation.
- The reference API moved from `/api/v1` to `/v2` (#171); the routes the body names under `/api/v1` are as they were designed, and `api/openapi.yaml` is the current contract.
- A second #171 pass reshaped the `/v2` contract (version 0.3.0): the prepare routes are `GET .../prepare/issuance` and `POST .../prepare/key-rotation`, the second taking `previous_key_id` and `public_key` (the JWK as a JSON object) in a body that changes nothing; the record, signature and reject routes are gone, as are revoke's and retire's `agent_id`, the registration fields the server ignored, the `Idempotency-Key` header, the `bearerAuth` scheme and the agent fields the server never set.

## Vocabulary

| Term | Meaning |
|---|---|
| Registry | The protocol role: the party an agent registers with, which issues identities and publishes records. Any implementation can play it. Used here for what is true of any implementation: the API, the operations, the conformance scenarios. Code keeps a `registry` package for the state machine. |
| Open DNSid Server | This implementation of the registry role: the open-source server module, binary and image this document describes; "DNSid Server" for short. |
| Importer | A program that imports this module to build a larger service on it, supplying its own implementations of the seams. |
| Seam | An interface or option the server exposes so other code can replace or extend a behaviour. |
| Managed (server-published) agent | An agent whose signed `_dnsid` record the registry publishes itself into a managed zone. The default and primary registration path. |
| Self-managed agent | An agent whose owner publishes the signed record into DNS themselves. Exposed for developers, tests and power users; not the default path. |
| Managed zone | A DNS zone the registry is configured to publish into through a `DNSProvider`. |
| Agent status | The lifecycle state machine: `PENDING → PROVISIONING → VERIFICATION → VERIFIED → READY`, plus the revoked, retired, rejected and cancelled states. |
| Protocol status | What `GET /v1/status/{domain}` and the SDK verifier report. A `READY` agent reports `ACTIVE`. |
| Local profile | `serve --store=memory`: in-memory store with a `state.json` projection, the private `.test` zone, no secrets. |
| Self-hosted profile | `serve --store=sqlite`: SQLite on one volume, the operator's DNS provider, API-key authentication. |
| Protocol CLI | `dnsid`: registry operations, key management and record verification. What an agent operator installs on a production host. |
| Developer-environment suite | `dnsid-devenv` (working name): the local harness, key generation, credential export and the conformance runner. |
| Default tenant | The single internal tenant the server runs under. Organisations are not a concept in the server. |

## Spec surface and reference contract

The draft defines the operational key, entity key, status and log services by their semantics and required properties, and names them only by URL inside the `_dnsid` TXT record. Their paths and document shapes are this server's choice; a second implementation may use any path as long as its record points there. Everything under `/api/v1`, registration and lifecycle, is this server's own contract, which a second implementation may adopt for compatibility with the SDKs but which the specification does not require. The conformance runner mirrors the split: its spec suite reaches the server the way a relying party does, from the TXT record alone, and never touches `/api/v1`; the reference suites drive the API. Which surface each route belongs to is in [surface.md](surface.md); the runner, its suites, its statuses and the rule that it imports no server code are in [conformance.md](conformance.md).

## 1. Purpose and scope

DNSid is a protocol: the `_dnsid` TXT record, its canonical serialisation, the verification flow, the trust model, and the transparency-log contract. Anyone can implement it. The client half of the protocol is already public. `github.com/dnsid-ai/dnsid-go` (Apache-2.0) carries record parsing and signing, the verifier, the C2SP log client, OIDC and Web Bot Auth helpers, and an HTTP client for the registry API with its wire types. The **Open DNSid Server** is the server half: what a registry operator needs to run the protocol for a single tenant, published as an open-source Go module in its own repository.

The server serves four audiences:

- **Self-hosters** who want a registry they control.
- **Protocol implementers** who need a reference server to test against.
- **Developers** who need a local registry, nameserver and TLS to build and test agents against.
- **Importers**: a larger service that imports the module and attaches its own features through the seams described in section 3.

What the server is not:

- Human identity and sessions.
- Organisations, invitations and membership. The server has one internal tenant (5.4).
- Billing and entitlements.
- A staff control plane or a console.
- Hosted-zone management: creating and delegating zones at a DNS provider (the Route 53 record provider itself is open, 3.9).
- Certificates from ACME and entity-key custody in a cloud KMS.
- The operated infrastructure of a hosted registry: replicated storage, Redis-backed rate limits, shared caches, an event bus.
- Co-signing, deferred to a later release (section 7).

Those are an importer's to add, and they plug in.

Working decisions. The overall shape is not settled. Rows marked firm are requirements; the rest are the current working position and might change.

| Decision | Status | Current position |
|---|---|---|
| Container | Firm | The server ships as a Docker image. Section 2.14. |
| Licence | Firm | Apache-2.0. |
| Extension model | Firm | Go library with plugin hooks; a separate process only where a process boundary buys something. |
| Shape | Working | Its own public repository; an importer uses it as a Go module. |
| Durable store | Working | SQLite (pure Go) behind the `registry.Store` interface, so a PostgreSQL store plugs in unchanged. |
| CLI | Working | Split into a small protocol CLI (`dnsid`) and a developer-environment suite (`dnsid-devenv`, working name) that owns the local harness. The command tree must accept commands added by another module. Sections 2.10 and 5.3. |
| Managed (server-published) agents | Working | The primary registration path. The mechanism ships here; a hosted multi-tenant tier built on it is an importer's. Self-managed registration stays exposed but is not the default. Sections 2.1, 2.12 and 5.1. |
| Tenancy | Firm | No organisations in the server. One internal default tenant; nothing on the wire names it. Section 5.4. |
| Operator auth | Working | API keys with a bootstrap admin key. The `api-key` command ships in the protocol CLI. Sections 2.8 and 3.7. |
| DNS providers | Working | Route 53, Name.com and CoreDNS providers ship here. The AWS SDK enters the module only through the Route 53 provider package. Section 3.9. |
| Workflow engine | Working | Synchronous in-process executor. A durable engine is a plugin. Section 5.5. |
| Co-signing | Deferred | Not in the first release. Section 7. |
| Module path | Open | Candidates are `github.com/dnsid-ai/dnsid-server` and `github.com/dnsid-ai/dnsid`. This document writes `<module>` as a placeholder. |

## 2. Functional feature set

The server does the following. Each item names the routes that realise it.

### 2.1 Agent identity lifecycle

Register an agent, prove possession of its key, and move it through the lifecycle `PENDING → PROVISIONING → VERIFICATION → VERIFIED → READY`, with revocation, retirement, rejection and cancellation. By default the registry publishes the agent's record itself under a managed zone (2.2, 2.12). Registering a self-managed agent, where the caller publishes the record under a domain they control, uses the same state machine and stays exposed for developers, tests and power users; it is not the default path. The transitions are the same in both modes and stay individually callable so a test can drive them one at a time.

- Routes: `POST /api/v1/agent`, `GET /api/v1/agent`, `GET /api/v1/agent/{fqdn}/status`, `GET /api/v1/agent/{fqdn}/events`, `POST /api/v1/agent/{fqdn}/{verify,challenge,revoke,retire,reject,cancel,renew}`.
- Behaviour that is protocol, not operator policy: one active agent per domain, key ban and domain block, small-order Ed25519 point rejection, exactly-one-key JWKS enforcement with thumbprint-equals-`kid`, idempotent create through the `Idempotency-Key` header.

### 2.2 Identity record publication

Produce the canonical `_dnsid` record content for an agent to sign, accept the owner's signature, and publish the record. By default the registry signs with its owner key and publishes and republishes the record itself into a managed zone (2.12). For a self-managed agent it returns DNS-ready zone records for the owner to publish.

- Routes: `POST /api/v1/agent/{fqdn}/record`, `POST /api/v1/agent/{fqdn}/signature`, `POST /api/v1/agent/{fqdn}/republish`.
- Record format from `dnsid-go` (`TXTRecord`, `ParseTXTRecord`, `DefaultPublishProfile`).

### 2.3 Public status and verification

Answer "is this domain's agent identity valid right now" for anyone, without credentials.

- Routes: `GET /v1/status/{domain}` (JSON or server-rendered HTML; this is the `su=` target published in the record), `POST /api/v1/verify`.
- Verification is `dnsid.NewVerifier` from the SDK plus log-evidence checks, in-process or delegated to a standalone verifier service (`POST /v1/{delegation,tls,domain,jwks,entity-jwks}`) when `VERIFIER_URL` is set.

### 2.4 Discovery and key publication

Serve the well-known documents a verifier or relying party fetches.

- Routes: `/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/.well-known/dnsid/entity.jwks`, `/.well-known/http-message-signatures-directory`, `/.well-known/openapi.json`, `/docs`.
- Per-agent hosts: a host router sends `*.<zone>` hosts to a handler that serves that agent's JWKS, OIDC discovery and Web Bot Auth directory. The local profile answers the accountable-entity JWKS for `dnsid.<gi>` hosts the same way.

### 2.5 OIDC federation

Exchange an agent's Ed25519-signed assertion for an OIDC token (RFC 7523 JWT-bearer grant) and publish the issuer's discovery document and signing keys.

- Routes: `POST /token`, plus the discovery and JWKS documents listed in 2.4.
- The provider's policy hooks (an organisation lookup, a zone lookup, an agent tier, a rate limiter) are options; the server runs without them. The signer is an interface; the open build has a file-backed RSA signer.

### 2.6 Transparency log

Prepare lifecycle entries (issuance, key rotation) for the agent to countersign, accept the fully signed entry, append it to a C2SP tile log, and serve checkpoints, tiles, entries, the policy document and per-domain completeness bundles.

- Routes: `POST /api/v1/agent/{fqdn}/tlog/issuance/prepare`, `POST /api/v1/agent/{fqdn}/tlog/key-rotation/prepare`, `POST /api/v1/agent/{fqdn}/tlog/events`; `GET /checkpoint`, `/tile/*`, `/entries/*`, `/dnsid-policy`, `/streams/{fqdn}`.
- Storage: tessera on the `posix` driver. A cloud driver, replica and KMS note signer attach through the same interfaces (3.9).
- Boundary: the package has two halves. Preparing and validating entries is registry work (the `/api/v1/agent/{fqdn}/tlog/*` routes). Appending and serving the log (`/checkpoint`, `/tile/*`, `/entries/*`, `/streams/*`) reaches the registry only through `tlog.Backend` and `tlog.SubmissionStore`. Whether the serving half becomes its own project is open question 6.12. The boundary stays clean so that split is a file move if it happens.

### 2.7 Co-signing (deferred)

Not in the first release. Section 7 records what it involves.

### 2.8 Operator authentication

Authenticate the human or automation that manages agents. The server uses API keys under its single internal tenant, plus agent self-authentication (Ed25519 JWTs) on the routes agents call themselves (`renew`, `tlog/*`).

- Keys are HMAC-hashed `dnsid_` tokens behind a small `Store` interface with memory and SQLite implementations.
- Routes: the key-management routes at `/api/v1/api-keys`, with no organisation segment; the caller's tenant comes from the principal. An importer with organisations mounts organisation-scoped routes in its own route group over the same service.
- CLI: `dnsid api-key create|list|revoke` ships in the protocol CLI (2.10), authenticated with whatever key the caller holds.
- Bootstrap: `dnsid-server api-key bootstrap` opens the store on the volume, creates one admin key for the default tenant and prints it once. The operator mints further keys with the CLI and puts the bootstrap key away. `DNSID_ROOT_API_KEY_HASH` remains for deployments that want the key declared up front; an operator cannot compute the HMAC without the server's secret, so the subcommand is the usual path.
- Not shipped: a UI for keys, and organisation-scoped key management.

### 2.9 Local harness

Run the whole thing on a laptop with no external services: an in-memory store with a restartable `state.json` projection, a private CA, CoreDNS and Caddy in compose, and convenience routes to add and reset agents. The `.test` zone is a managed zone (2.12) with the CoreDNS provider. Each agent in it is its own governance identity (`alice.test`, ek host `dnsid.alice.test`), with the governance domain derived from the agent's domain (5.4).

- Routes: `/local/reset`, `/local/agent`, `/local/agent/{fqdn}`, plus every route in sections 2.1 to 2.8 through the same handlers a deployment uses.
- Split: the server side of this (the memory profile, `state.json`, the `/local/*` routes) stays in the server binary. The orchestration side (compose rendering, CoreDNS and Caddy templates, the private CA, `up`/`down`/`env`/`reset`/`run`) is developer tooling and belongs to the developer-environment suite in 2.10.

### 2.10 Command line: a protocol CLI and a developer-environment suite

A `dnsid` command line has three kinds of command:

| Kind | Commands | Talks to | Heavy dependencies |
|---|---|---|---|
| Registry operations an agent operator runs | `init`, `agent list`, `status`, `verify`, `challenge`, `log issue`, `revoke`, `token`, `record publish`, `api-key`, `version` | a registry over HTTP, through `dnsid-go`'s `HTTPRegistryClient` | none beyond `dnsid-go` |
| Pure verification | `record inspect`, `record verify` | DNS and the transparency log directly | `dnsid-go` |
| Developer tooling for the local harness | `up`, `down`, `env`, `reset`, `run`, `agent *`, `export` (bundles local credentials), key and JWK generation, the compose and CoreDNS/Caddy rendering, and the conformance runner | Docker, the filesystem, the local server's `/local/*` routes | Docker Compose orchestration, CoreDNS and Caddy templates, private-CA generation |

The working direction is to keep the third kind in its own suite, working name `dnsid-devenv`. "local" on its own collides with the local profile. The protocol CLI stays small (`dnsid-go` and the agent's local configuration, nothing that shells out to Docker), which is what an agent operator installs on a production host. The developer-environment suite carries everything that exists to stand up, populate, inspect and test a local or CI server: the harness commands, key generation, credential export, the compose and CoreDNS/Caddy rendering, and the conformance runner from 2.11. Whether the suite is a second binary in the same module or its own module is an open question in 5.3.

`--server` defaults to the local server. That is a developer default and lives in the developer-environment suite's environment (`dnsid-devenv env` emits `DNSID_SERVER`).

### 2.11 Conformance runner

Drive a registry at a URL through the lifecycle end to end. The runner depends only on `dnsid-go` and its own packages. The protocol scenarios (health, challenge, identity record, lifecycle, retirement, key rotation, reject, error recovery, managed registration) are the server's conformance suite, shipped as part of the developer-environment suite (2.10) rather than in the container image. Since managed registration is the default path (2.1), each lifecycle scenario runs in managed mode, and the self-managed runs are a variant the runner enables when the server exposes that path.

### 2.12 Managed zones and server-published records

The primary registration path. The self-hosted profile is configured with one or more managed zones, each naming a `DNSProvider` (Route 53, Name.com, CoreDNS, or an operator's own) and the credentials it needs. An agent registered under a managed zone is marked `Managed`: the registry signs its record with the owner key on the volume, publishes and republishes it through the zone's provider, and hosts the agent's JWKS itself. The open default for `WithManagedZoneResolver` (3.3) is a static lookup over the configured zones.

Out of scope is a hosted tier built on this mechanism: creating and delegating zones at the provider, salted deterministic names, per-tenant caps, ACME wildcard certificates and billing (5.1). The local `.test` zone is a managed zone with the CoreDNS provider.

### 2.13 Operating profiles

| Concern | Local profile (`serve --store=memory`) | Self-hosted profile (`serve --store=sqlite`) |
|---|---|---|
| Store | memory store + `state.json` projection | SQLite store behind `registry.Store` |
| Operator auth | `--allow-insecure-anonymous` (an accept-all principal, explicit and loud), or a bootstrap API key | API keys; first key from `api-key bootstrap` |
| Workflows | synchronous in-process executor | same executor; a durable engine is a plugin |
| DNS and TLS | CoreDNS provider writing the compose stack's zone files; Caddy and a private CA for TLS | the configured managed zones' providers (Route 53, Name.com, CoreDNS or a custom `DNSProvider`); real certificates at the ingress |
| Transparency log | tessera `posix` backend, file note key | same; a cloud backend is a plugin |
| OIDC signer | file-backed RSA key | same; a KMS signer is a plugin |
| Verification | in-process `dnsid.NewVerifier` | in-process, or the `dnsid-verifier` sidecar when `VERIFIER_URL` is set |

### 2.14 Distribution

Shipping as a Docker image is a requirement, and it constrains several choices earlier in this section.

- **One multi-call image.** The image carries `dnsid-server` and `dnsid-verifier`; the default command is `dnsid-server serve`. It builds a static `CGO_ENABLED=0` binary and copies the OpenAPI document in. The pure-Go SQLite driver is what keeps the self-hosted profile static; a cgo SQLite would force a glibc base image and per-arch build complexity.
- **Configuration** by environment variables and flags only. The memory profile needs no secret at start. The self-hosted profile needs at most one (the bootstrap API-key hash or key file; none if the operator runs `api-key bootstrap` after first start) plus each managed zone's DNS provider credentials.
- **One persistent volume** (`/data` by convention) holding the SQLite database or `state.json`, the tessera `posix` log storage, and generated key material: the log note-signing key, the OIDC RSA signing key and the owner signing key for managed zones. Generated on first start when absent; operators who want to bring their own mount them into the same paths. Whether private keys live on the volume or are injected is the self-hoster's call; both work.
- **Ports.** One HTTP port for the API and well-known documents. The container does not terminate TLS; the local harness puts Caddy in front and a self-hoster puts their ingress in front. Per-agent host routing needs wildcard DNS for the managed zone pointed at the same ingress.
- **Single writer.** SQLite and the `posix` log are one-writer stores, so the self-hosted profile is one replica. Horizontal scale, replicated storage and shared caches are plugins in section 3.
- **Health** at `GET /health`; readiness is the same endpoint until a readiness seam is wired (`WithReadinessCheck`).
- **Publishing.** `ghcr.io/dnsid-ai/<repo>` with tags equal to the module version, multi-arch (`linux/amd64`, `linux/arm64`), built by the repository's release workflow, with a smoke test that renders the Caddy and CoreDNS files.
- **What is not in the image.** The developer-environment suite (2.10) and its compose file are not baked in; they reference the image. The rendering of compose, CoreDNS and Caddy configuration lives in the developer-environment suite so the image does not carry Docker-orchestration templates.

## 3. Plugin seams and extension points

The extension model is compile-time Go composition. An importer's `main` imports this module and its own packages and assembles them; a third party does the same with theirs. Every seam in this section is a small interface defined where it is consumed, with a working open default, so the server runs alone and each added feature is an addition rather than a precondition.

### 3.1 Composition API

```go
// package api
type Deps struct {
    Registry  *registry.Registry // state machine over registry.Store
    Auth      Authenticator      // section 3.7
    Workflows Workflows          // section 3.6
}

func New(deps Deps, opts ...Option) (*Server, error)
```

`Deps` has three required fields. Everything else is an `Option`, and every option has a default that works with nothing else configured. An importer's assembly is one call, in outline:

```go
srv, err := api.New(api.Deps{
    Registry:  registry.NewRegistry(store, registry.WithTransitionObserver(outbox.Observer{...})),
    Auth:      api.Chain(apikeys.Authenticator(svc), sessions.Authenticator(validator, tenantResolver)),
    Workflows: durableengine.New(client, taskQueue),
},
    api.WithRouteGroup(sessions.Routes(...)),
    api.WithRouteGroup(orgs.Routes(...)),
    api.WithRouteGroup(zones.Routes(...)),
    api.WithCreateGate(entitlements.NewGate(...)),
    api.WithDNSPublisher(zonePublisher),
    api.WithMiddleware(tracing.Handle),
    api.WithLimiter(api.LimitVerify, redislimiter.New(...)),
    ...
)
```

### 3.2 Route groups and mounts

```go
type RouteGroup func(r chi.Router, tk Toolkit)

type Toolkit struct {
    RequireAuth func(http.Handler) http.Handler
    RequireCSRF func(http.Handler) http.Handler
    Limit       func(name string) func(http.Handler) http.Handler
    Principal   func(*http.Request) *Principal
    WriteError  func(w http.ResponseWriter, status int, code, msg string)
}

func WithRouteGroup(g RouteGroup) Option                 // mounted under /api/v1 after core middleware
func WithHandler(pattern string, h http.Handler) Option   // root-level mount (OIDC provider, co-sign handler, tlog handlers)
func WithHostHandler(host string, h http.Handler) Option  // host-routed mount (per-agent hosts, OIDC issuer hosts, ek host)
func WithNotFound(h http.Handler) Option                  // what answers a route nothing owns
func WithMiddleware(mw ...func(http.Handler) http.Handler) Option // after panic recovery and trusted proxy, before the request logger
func WithPreAuth(mw func(http.Handler) http.Handler) Option       // runs before RequireAuth; API-key-to-context middleware
```

Building the router is: root middleware, then the core protocol routes, then each registered group in registration order, then opaque handlers, then not-found. Registering a pattern the core already owns is a startup error, not a silent override. The handler kit the groups need is exported: `WriteError`, `WriteJSON`, `WriteRateLimited`, `HandleError`, `AuthContextFrom`, `RequireAuth`, `RequireCSRF`, `RequireAuthOrAgentAuth`, `RateLimit`, and `(*Server).OwnedAgent`.

Chi stays in the public API. Hiding it behind a router abstraction would cost the shared middleware chain that `Toolkit` exists to share.

Route groups are how an importer adds login and session routes, organisation and membership routes, hosted-zone management, a staff control plane, metrics and admin routes, and a console as the not-found handler.

### 3.3 Handler seams

Some behaviour an importer adds has to run inside a core handler's request, often inside its transaction. These cannot be route groups. They are options typed on the module's own types, each with a no-op default.

| Option | Interface | Open default |
|---|---|---|
| `WithCreateGate(g)` | `Authorize(ctx, tenantID, env) (allow bool, reason string, commit func(ctx), err)`; `RecordRegistration(ctx, tenantID, agentID) (ref string, recorded bool, err)` | allow everything |
| `WithCreatePolicy(p)` | `Allow(ctx, req, principal) error` | allow what the protocol allows |
| `WithTierProvisioner(p)` | provisions a domain before registration, for a registration path that acquires one | none |
| `WithManagedZoneResolver(r)` | `ZoneForAgentDomain(ctx, domain, tenantID) (*Zone, error)` | static lookup over the configured managed zones (2.12) |
| `WithDNSPublisher(p)` | `PublishAgentRecords`, `UpdateSignedDNSIDRecord`, `DeleteAgentRecords` | publisher over the zone's `DNSProvider` |
| `WithJWKSPublisher(p)`, `WithJWKSReader(r)` | typed on `json.RawMessage` | the server's own store |
| `WithIdentityRecordSigner(s)` | a signer | file-backed owner key on the volume |
| `WithIdempotencyStore(s)` | a store | in-memory |
| `WithDomainVerifier`, `WithJWKSFetcher`, `WithEntityJWKSFetcher` | single-method fetchers | in-process `dnsid.NewVerifier`, a caching JWKS fetcher |
| `WithLimiter(name, rl)` | `RateLimiter`; names are exported constants (`LimitVerify`, `LimitCreate`, `LimitMutation`, `LimitStatusAgent`, `LimitTLogWrite`, ...) | in-memory limiter with sensible defaults; unknown name is a startup error |
| `WithReadinessCheck(c)` | a check | none |
| `WithTracer(t)` | `StartSpan(ctx, op, name) (context.Context, Span)` | no-op |

Options that only configure a handler an importer mounts belong to that importer's route group as constructor arguments, not to this module.

### 3.4 Lifecycle hook inside the transaction

A lifecycle transition commits inside a store transaction, and some side effects, an outbox row for an event bus for one, must commit with it. A core package cannot depend on any particular outbox. The hook is an observer:

```go
// package registry
type TransitionObserver interface {
    // Runs inside the transaction that commits a lifecycle transition.
    // An error rolls the transition back. Observers touch only tx and do no network I/O;
    // durable side effects belong in an outbox row written through tx.
    OnTransition(ctx context.Context, tx Store, agent *Agent, from AgentStatus, fromProtocol ProtocolStatus) error
}

func WithTransitionObserver(o TransitionObserver) Option
```

An importer's outbox package ships an observer that writes its row, including any capability check on the transaction, which then lives in the package that owns the capability. There is no post-commit hook. A transactional outbox is the after-commit mechanism, and a post-commit callback would reintroduce the hazard where one side describes a transition the other never committed. `TransitionWithFinalize` and `CompleteAgentChallenge(..., finalize func(Store) error)` are the in-transaction primitive for callers that need it.

### 3.5 Storage

`registry.Store` is `AgentStore`, `ModerationStore`, `PublicationStore`, `ChallengeStore`, `EventStore`, and `InTransaction(ctx, func(tx Store) error)`. It has no organisation, billing, API-key, user or staff methods; those are separate interfaces an importer's store may also implement, and they stay separate. Two members are optional capabilities that a consumer detects by assertion rather than requiring of every store: `MetricsStore` (dashboards) and `ListManagedAgentsWithRecord` (republish-all). The memory store implements both so the conformance suite covers them.

Implementations share the interface: the memory store (local profile), the SQLite store (self-hosted profile) and whatever an importer supplies, PostgreSQL for one. `storetest.RunStoreConformance` is exported and is the contract all of them pass. A change to `Store` therefore fails in an importer's test suite before the version bump merges.

Replicated and cached storage are **decorators** over any `Store`. Two rules make decorators safe:

1. **A decorator wraps the transaction too.** `InTransaction` forwards to the primary and hands the callback a decorated transaction whose reads all go to the transaction connection. Inside a transaction, a read through a second pooled connection can deadlock the pool. A cache decorator's in-transaction instance bypasses the cache on read and invalidates on write. This is also what keeps `registry.ContextWithTxStore` correct under decoration: whoever calls it stores the decorated transaction.
2. **A decorator exposes `Unwrap() Store`**, and the module ships `registry.As[T any](s Store, target *T) bool`, which walks `Unwrap` until a layer satisfies `T`. Capability checks use it instead of a bare type assertion, so a replica or cache between the state machine and the primary does not silently switch a capability off.

A read-replica decorator routes `GetAgent`, `GetAgentByDomain`, `GetActiveAgentByDomain`, the `List*` methods, `ListEventsByAgent` and the counts to the replica when the call is not inside `InTransaction`, `TxStoreFromContext` is empty, and the caller has not marked the context read-your-writes (`RequireFresh(ctx)`, which the post-create `GetAgent` in the API sets). The public surfaces, `/v1/status/{domain}`, OIDC agent lookup and the well-known JWKS, are where the replica pays off; the state machine's own reads always go through the transaction, so replica lag cannot corrupt a transition.

### 3.6 Workflow engine

The API handlers need very little from the workflow engine: five starts (registration, revocation, retirement, DNS publish, cleanup) that set only an ID and a queue, and four signals.

```go
// package api
type Workflows interface {
    StartRegistration(ctx context.Context, in lifecycle.RegistrationInput) error
    StartRevocation(ctx context.Context, in lifecycle.RevocationInput) error
    StartRetirement(ctx context.Context, in lifecycle.RetirementInput) error
    StartPublish(ctx context.Context, in lifecycle.PublishInput) error
    StartCleanup(ctx context.Context, in lifecycle.CleanupInput) error
    SignalConfirmReady(ctx context.Context, agentID string) error
    SignalChallengeVerified(ctx context.Context, agentID string) error
    SignalTLogIssuanceAccepted(ctx context.Context, agentID, ref string) error
    SignalCancel(ctx context.Context, agentID string) error
}
```

`Start*` is idempotent per agent: starting a registration that is already running returns nil. Any workflow-ID scheme (`"registration:"+agentID`) is an adapter detail and stays out of the contract. Input structs and signal names live in a `lifecycle` package.

The **open default** is a synchronous executor. It owns a mutex per agent rather than one global mutex, so registrations do not serialise behind each other. It runs the activities in order: the transition to `PROVISIONING`; on confirm-ready, the TLS check with retry, the JWKS fetch and validation, storing the public key and generating the challenge; on challenge-verified, `VERIFIED` then `READY`; on tlog acceptance, the managed completion path. It detaches into a goroutine after `PROVISIONING` so the HTTP contract matches a durable engine's asynchronous behaviour. Crash recovery is `Registry.CheckProvisioningTimeout` plus the cleanup sweep.

A **durable engine** such as Temporal attaches as a small adapter mapping each verb to its start and signal calls. The activities are a plain struct over the protocol core (`Registry`, a `GovernanceResolver` (5.4), `TLSVerifier`, `JWKSFetcher`, `DNSProvider`, `JWKSPublisher`, `TLog`, `TLogSubmissions`, `IdentityRecordSigner`, `AppURL`, `TLogStreamRef`, `Logger`) that an importer embeds in a struct of its own with more fields. The engine's workflow functions call the methods by name, so the worker registers the importer's struct and nothing else changes.

### 3.7 Authentication

```go
// package api
type Principal struct {
    Subject  string // "user:<id>", "apikey:<id>", "agent:<domain>"
    TenantID string // the default tenant here; an organisation in an importer with tenancy
    Admin    bool
    Cookie   bool   // credential came from a cookie, so RequireCSRF applies
}

type Authenticator interface {
    // (nil, nil) means "not my credential"; the chain moves on. An error is 401.
    Authenticate(r *http.Request) (*Principal, error)
}

func Chain(a ...Authenticator) Authenticator
```

Agent self-authentication (Ed25519 JWTs on `renew` and `tlog/*`) is protocol behaviour and is a third authenticator in the chain.

The **open default** is API keys: HMAC-hashed `dnsid_` tokens, a `Store` with five methods, memory and SQLite stores. The first admin key for the default tenant comes from `dnsid-server api-key bootstrap` or from `DNSID_ROOT_API_KEY_HASH` (2.8); the `/api/v1/api-keys` routes and the `dnsid api-key` command let a self-hoster mint more. A server with no authenticator configured refuses to start unless `--allow-insecure-anonymous` is passed, which installs an accept-all principal and warns on every start. The local profile uses that flag.

An importer with human users adds a **session authenticator** (reads the session cookie or bearer, validates it with its identity provider, resolves the tenant, sets `Cookie: true`) plus a route group for login. None of that enters the module.

### 3.8 Verification, caching and throughput

The single-method interfaces the API and activities consume are the decoration points for caches:

- `api.DomainVerifier` and `api.JWKSFetcher`/`EntityJWKSFetcher` for the public verify and well-known paths.
- `TLSVerifier`, `JWKSValidator`, `ZoneDelegationChecker` for the registration activities.
- The JWKS fetcher's in-process TTL cache is the default; a shared Redis-backed fetcher is a drop-in.
- `RateLimiter` (with optional `WindowedRateLimiter` for `Retry-After`) for every limiter; the default is in-memory or a no-op.

For fan-out, the verifier is a sidecar: `verifier.Client` satisfies all five interfaces in the preceding list, and the assembly wires it in when `VERIFIER_URL` is set. It is credentialless and stateless, and it exists for network isolation and horizontal scale of outbound DNS and TLS work. It ships in the module and is the one request-path process boundary 3.11 keeps.

### 3.9 DNS, keys, log backends, OIDC hooks, events

Interfaces with a documented open default, each a place an importer plugs in:

| Seam | Interface | Open default | Examples of plugins |
|---|---|---|---|
| DNS publication | `DNSProvider` (create, delete, list) | Route 53, Name.com, CoreDNS zone files, memory (all in `dnsprovider/`) | hosted-zone management at a provider, domain purchase at a registrar |
| Signing keys | `KMSSigner`, `KMSClient`, `KMSAPI` | file-backed Ed25519 and RSA signers, a local KMS | cloud KMS adapters |
| Log storage | `tlog.Backend`, `tlog.SubmissionStore`, `tlog.Replica`, `note.Signer` | `tlog.NewFileBackend`, tessera `posix` | a cloud tessera driver, an object-store replica, a KMS note signer |
| OIDC policy | `oidc.WithOrgLookup`, `WithZoneLookup`, `WithAgentTier`, `WithRateLimiter` | unset | a tenant lifecycle gate, zone lookup, tier |
| Status events | `statusevent.Envelope` (versioned, `SchemaVersion`) and a `Publisher` | webhook publisher | an event-bus publisher, CDN cache invalidation |
| Idempotency | `api.IdempotencyStore` | in-memory | a database table |

The `DomainIdentityActivated`/`Revoked`/`Retired` shapes with `SchemaVersion` are a stable wire contract. Exporting them means a self-hoster can consume through webhooks the same stream a hosted registry consumes through its event bus, and reactive features (a billing ledger, notifications, cache invalidation, analytics) can run as consumers instead of in-request code.

### 3.10 CLI

The CLI gets a registration seam, `App.Register(Command)`. The `dnsid` binary registers the registry-operation, verification and `api-key` commands; the developer-environment suite registers the harness commands into its own tree (or into `dnsid` if the two are ever shipped together); an importer registers its own commands the same way. Whether and how the developer and importer suites ship is section 5.3; the seam is needed under every option.

### 3.11 Process boundaries

- **Verifier**: the only request-path sidecar. Stateless, credentialless, typed error codes survive the hop.
- **Process roles that share the database**: a durable-engine worker, a log appender, an outbox poller and publisher, an expiry sweeper. These are separate deployments of an importer's binary, not HTTP sidecars; their contract with the API process is the database and the engine.
- **Event consumers behind the server**: reactive features on the status-event stream described in 3.9.
- **Not a gateway in front**: a proxy that authenticates sessions and forwards to the server with an internal credential would inject identity through a header at scale, double the hop on every request, and still could not run an entitlement gate inside the create transaction.
- **Never sidecar anything that shares a `Store` transaction**: an entitlement gate's reserve-and-commit inside `POST /agent`, managed-zone resolution during create, the idempotency check-and-store, the outbox write, a provider's read-modify-write lock. These need the request's principal or a `func(Store) error`, neither of which crosses a process boundary.

### 3.12 Why compile-time composition and not runtime plugins

Go's `plugin` package requires an identical toolchain and identical versions of every shared dependency, works on Linux and macOS only, cannot unload, and the `InTransaction` closure would still be an in-process function call, so it buys nothing over an import. gRPC plugins (`hashicorp/go-plugin`) require every crossing value to be serialisable; `InTransaction`'s callback, `TransitionObserver`'s transaction, `CreateGate`'s `commit func(ctx)` and `http.Handler` route groups cannot cross a process boundary without redesigning the transaction model. The one place RPC is right is the verifier, and it already is one.

Versioning between this module and an importer follows the pre-1.0 "no shims" rule:

- The module tags `v0.N.0`. An importer pins an exact tag.
- A release-candidate tag allows an importer's pull request to run its end-to-end suite against an unreleased change.
- Developers use a gitignored `go.work` pointing at a local checkout, never a committed `replace`.
- A breaking change lands as a tag here, then a bump in the importer that adapts, with no compatibility layer in either module.

### 3.13 Per-feature attachment

How features a larger service might add attach. P = in-process plugin implementing an interface here. S = sidecar. N = new code layered on the library with no interface change. X = a route group or process outside this module.

| Feature | Mode | Attaches through | Note |
|---|---|---|---|
| PostgreSQL store | P | `registry.Store` + `storetest` | Same contract as SQLite. |
| Read replicas, redundant storage | N + P | `Store` decorator | Rules in 3.5. |
| Verification result cache | P | `api.DomainVerifier`, `api.JWKSFetcher`, `TLSVerifier`/`JWKSValidator` | Pure decorators. |
| Shared JWKS cache | P | `WithJWKSFetcher` | The module keeps the in-process TTL cache. |
| Status cache at a CDN | X | event consumer | Never seen by the module. |
| Redis rate limiters | P | `WithLimiter(name, RateLimiter)`, `oidc.WithRateLimiter` | |
| Verifier fan-out | S | `verifier.Client` | Existing sidecar; scale horizontally. |
| Durable workflow engine | P | `api.Workflows` | A small adapter; the worker is a process role. |
| Human sessions, organisations, users | X + P | `Authenticator`; route groups | Organisations are the importer's; the server sets `Principal.TenantID` to the default tenant. |
| Billing and entitlements | P | `WithCreateGate` | Must run inside `POST /agent`'s transaction. |
| API keys | here | `/api/v1/api-keys`, `dnsid api-key` | Organisation-scoped routes and a management UI are an importer's. |
| Managed zones | here | `WithManagedZoneResolver`, `WithDNSPublisher`, `WithJWKSPublisher/Reader`, `WithIdentityRecordSigner`, `WithHostHandler` | The default registration path (2.12). |
| Hosted multi-tenant zone tier | X + P | `WithManagedTier`, a zones route group, a naming scheme | Salted names, caps, ACME, billing (5.1). |
| Domain purchase at registration | X | a route group; a domain store; its own workflow | Purchase, budgets, ACME. |
| Hosted-zone management | X | a zones route group; zone stores | The Route 53 record provider is here (3.9); creating and delegating hosted zones is not. |
| Entity-key custody | P | `KMSSigner`, `KMSAPI`, `WithIdentityRecordSigner` | A local KMS here; cloud KMS, a custody store and runtime are an importer's. |
| ek host (`dnsid.<gi>` hosting) | X | `WithHostHandler` | The server answers `/.well-known/dnsid/entity.jwks` on its own host only. |
| Event outbox | P | `registry.TransitionObserver` + an `OutboxEmitter` capability | Poller and publisher are a process role. |
| Transparency log backends | P | `tlog.Backend`, `SubmissionStore`, `Replica`, `note.Signer` | `posix` here; cloud drivers elsewhere. |
| OIDC policy | P | `oidc.With*` | Already options. |
| Console SPA | X | `WithNotFound` | The server serves `/docs` only. |
| Error tracking and tracing | P | `WithMiddleware`, `WithTracer` | Prometheus metrics stay here. |

## 4. Module layout and relationship to `dnsid-go`

### 4.1 Layout

Top-level packages are the ones an importer must import to implement stores, mount route groups, run activities or extend the CLI. Assembly detail stays under `internal/`. The binary set is provisional; in particular the developer tools might become a second module (5.3), in which case `local/` and `conformance/` become that module's packages and `cmd/dnsid-devenv` moves with them.

```text
<module>
├── go.mod                 dnsid-go, chi/v5, lestrrat-go/jwx/v3, tessera core + storage/posix,
│                          google/uuid, golang.org/x/net, modernc.org/sqlite,
│                          aws-sdk-go-v2 (imported by dnsprovider/route53 only)
│                          never: a workflow engine SDK, an ORM, a PostgreSQL driver,
│                          a Redis client, an error tracker, tessera's cloud storage
├── Dockerfile             multi-call image: dnsid-server, dnsid-verifier
├── cmd/dnsid-server       serve (--store=memory|sqlite)
├── cmd/dnsid-verifier
├── cmd/dnsid              protocol CLI: registry operations, record inspect/verify
├── cmd/dnsid-devenv       developer tools: local harness, generate, key generation,
│                          credential export, conformance runner              (provisional)
├── api/                   protocol routes, Deps, Options, Toolkit, handler kit
├── registry/              Store, memory store, Registry, state machine        (+ statusevent/, storetest/)
├── store/sqlite/          the durable store
├── model/  lifecycle/  activities/
├── crypto/  jose/  jwtutil/  oidc/  oidcissuer/  keys/  authn/  apikeys/
├── verify/  dnsdelegation/  verifier/  tlog/  c2sptrust/  verifylog/
├── dnsprovider/           memory, coredns, route53, namecom
├── ekcustody/ (core + local KMS)  ekname/  idrecord/  jwksservice/
├── httpclient/  netutil/  dnsresolver/  domainutil/  redact/  cache/  querystats/
├── cli/  cliflags/  agentconfig/  buildinfo/
├── local/  conformance/   developer-environment packages
└── internal/
```

### 4.2 Relationship to `dnsid-go`

Rule: the SDK holds what an agent or a verifier needs; the server module holds what only an operator runs. Nothing server-side (the `Store`, the state machine, handlers, the OIDC provider, the tessera service) goes into the SDK, and the SDK stays small enough to embed in an agent.

The server does not publish duplicates of what the SDK has: domain normalisation and validation, the JWK thumbprint, the TXT tag-value rules, the witness JWT. The `dnsid-go/registry.go` wire types (`CreateAgentRequest/Response`, `AgentDetail`, `AgentListResponse`, `EventListResponse`, `IdentityRecordRequest/Response`, `SignatureRequest/Response`, `ChallengeRequest`, `RevokeAgentRequest`, `RetireAgentRequest`, `LifecycleResponse`, `PreparedRegistryEvent`, `SubmissionResult`, `KeyRotationPreparationRequest`, `CanonicalRecordContentResponse`) are the server's types by alias. Where the two differ, the SDK is the contract; the public verify route takes the SDK's `VerifyDomainRequest/Response`.

## 5. Details needing further consideration and design trade-offs

### 5.1 How much of the managed tier is open (decided: mechanism open)

The managed tier has two layers. The **mechanism**: an agent marked `Managed` under a zone the registry controls, the registry publishing the signed record through `DNSProvider`, hosting the agent's JWKS itself, and signing with an owner key. A **hosted tier** built on it: a public zone anyone can register under, a salt secret that makes names unguessable, a cloud DNS provider and ACME wildcard certificates, per-tenant agent caps, a cleanup schedule, billing, and an entity-key host.

| Option | Consequence |
|---|---|
| Mechanism here, hosted tier an importer's (chosen) | The local `.test` zone keeps working as a managed zone. A self-hoster can run their own managed zone with any DNS provider. An importer supplies cloud DNS, ACME, caps and billing through the hooks in 3.3. |
| No managed tier here | Cleanest story, but the server can register only self-managed agents and the local harness loses its managed path. |
| Everything here, including hosted-zone management and ACME | Publishes the operational half of a hosted service. (The Route 53 record provider alone is here under 3.9; this option is about the hosted-zone and certificate machinery around it.) |

### 5.2 Module path and repository name (undecided)

`github.com/dnsid-ai/dnsid-server` names what the module is and sits beside `dnsid-go`, `dnsid-py`, `dnsid-ts`, `dnsid-sdk-compliance` and `dnsid-cookbook`. `github.com/dnsid-ai/dnsid` reads as "the" DNSid implementation, but collides in conversation and tooling with the CLI binary name. Whichever is chosen also names the image (`ghcr.io/dnsid-ai/<repo>`).

### 5.3 CLI shape: protocol CLI, developer tools, an importer's commands

The CLI is the least settled part of the design. Three questions, in order of how much they change.

**Where the developer-environment suite lives.**

| Option | Consequence |
|---|---|
| Second binary in the server module (`cmd/dnsid-devenv`) | One repository, one release train, one version to pin. The module's `go.mod` gains nothing (compose orchestration is shelling out to `docker`, not a Go dependency), but the module now contains templates and harness code that the server and protocol CLI do not use. |
| Separate module and repository (working name `dnsid-ai/devtools`) depending on the server module | Clean separation: the server module is only what runs a registry; the tools evolve on their own cadence, can grow language-agnostic pieces (compose files, fixtures, cookbook material) and can later host tooling for the SDKs too. Costs a second release train and a version-compatibility matrix between tools and the server. |
| One `dnsid` binary with `local *` inside it | Puts Docker orchestration and CA generation into the binary an agent operator installs on a production host. |

Recommended default: start as a second binary in the server module, and cut the tools out into their own module after the module's API is stable enough to pin. The `App.Register` seam makes that a later, mechanical change. Whatever the choice, the protocol CLI must not import anything that shells out to Docker.

**What goes in each suite.** Protocol CLI: `init`, `agent list`, `status`, `verify`, `challenge`, `log issue`, `revoke`, `token`, `record publish|inspect|verify`, `api-key create|list|revoke`, `version`. Developer tools: `up|down|env|reset|run|agent *`, `export`, key and JWK generation, the rendering of compose, CoreDNS and Caddy configuration, the conformance runner, and the `--server` default to the local server (`env` exports `DNSID_SERVER`). `init` is the one command that straddles: it generates a key and registers. It stays in the protocol CLI because registering is the operator's act; the developer tools can wrap it for `agent add`.

**How an importer's commands ship.** Three ways to add commands such as zone or admin management that this module does not have:

| Option | Consequence |
|---|---|
| A superset binary built by the importer through `App.Register` | One binary for its users; the binary here is the reference for shared commands; two things called `dnsid` exist in the world. |
| PATH plugins (`dnsid-zone`, `dnsid-admin`, ...) discovered like `gh` or `kubectl` extensions | One `dnsid`; adds a discovery mechanism and a second install step. |
| No extra CLI; a console only | Simplest; loses CLI parity for the importer's features. |

The registration seam is required for the first two and harmless for the third.

### 5.4 Tenancy (decided: no organisations in the server)

The server has no organisation concept. Nothing in its routes, configuration, OpenAPI document or CLI names one. Internally, the store keeps a tenant key with an exported default tenant constant, because scoping every `Store` method by tenant from the start lets an importer add tenancy without forking the persistence contract or bolting it on as a wrapper. The server always writes the constant and the open authenticator always sets `Principal.TenantID` to it.

No organisation type ships. What the server needs from one is a governance domain for record derivation, and that becomes a `GovernanceResolver` seam consumed by the activities (3.6). The self-hosted profile's default returns the operator's configured governance domain. The local profile derives one per agent from the agent's own domain, which is how each `.test` agent is its own accountable entity (2.9) without a per-agent organisation. An importer supplies a resolver backed by its organisation model.

### 5.5 Synchronous executor durability

A self-hosted server that crashes mid-registration leaves the agent in `PROVISIONING` or `VERIFICATION`. `CheckProvisioningTimeout` and the cleanup sweep recover that. Document it and treat a durable engine as a plugin. The Temporal SDK is Apache-2.0, so an adapter could ship in this module; decided: not for now, keeping `go.mod` free of the SDK. Revisit if third parties ask.

### 5.6 Fields on protocol types

The agent type carries `Managed` and `ZoneID`, the identity-record expiry used by a republish sweep, and the retirement log-anchor fields; the state machine reads some of them. Recommended: keep `Managed` and `ZoneID` as the protocol-neutral notion of a publisher-managed identity, keep the log-anchor fields (retirement anchoring is protocol), and let an importer keep fields for its own tiers in a side table keyed by agent ID.

### 5.7 Chi in the public API

`RouteGroup` takes `chi.Router`. The alternative, `Mount(prefix, http.Handler)` only, loses the shared middleware chain and `Toolkit`. If router independence is ever wanted, `Toolkit` is the only thing to retype.

### 5.8 Two OpenAPI documents

There are two documents: the protocol document, generated here and embedded in the server at `/.well-known/openapi.json`; and whatever an importer generates from its own route groups and serves at a management path. Each repository's freshness gate watches only its own inputs. Route groups can expose an optional `OpenAPIContributor` so the served document can merge contributions if a single document is preferred at runtime.

### 5.9 Tessera `posix` in production

The log runs on tessera's `posix` driver. Whether that is production-grade for a self-hoster (single node, no replica) or is documented as local-only until a second backend exists is a call to make explicitly. Either way the log origin must be independent of the hostname for anyone running their own log, and trust profiles are configuration, with a built-in profile and operator profiles accepted alongside it.

### 5.10 No hard-coded origins

No issuer, application or log URL may fall back to any particular operator's domain. A self-hosted server derives every published URL from its own configuration.

## 6. Open questions

Each of these has more than one defensible answer. They are listed roughly in the order in which a decision on one constrains the others. Questions decided since the first draft keep their number and are marked, so references stay stable. Where a trade-off subsection in section 5 already covers the detail, it is referenced rather than repeated.

### 6.1 Module granularity

- **One module**, several binaries. Simplest to pin, release and reason about.
- **Two modules**: the server, and developer tools. Keeps the server module lean; the tools evolve on their own cadence.
- **Three or more**: the server, developer tools, and a shared leaf module holding `Store`, the model types and the status-event envelope, so an implementation of `Store` does not import the server.

What decides it: whether anything outside this module will ever need the interfaces without the server. If yes, a leaf module is worth having; if not, it is one more module to version for no one.

### 6.2 Where the developer tools live (name decided: `dnsid-devenv`; location open)

- **Second binary in the server module.** One release train; tools and the server ship in lockstep with the `/local/*` routes and `state.json` format they depend on.
- **Own repository and module.** The tools are the component most likely to grow non-Go content (compose files, fixtures, cookbook material, SDK harnesses) and the least likely to be wanted on a production host.
- **A single `dnsid` binary** with `local *` inside it.

What decides it: how soon the tools need a cadence and a home of their own, against the cost of a compatibility matrix between tools and server versions. Detail in 5.3.

### 6.3 Tenancy (decided)

No organisations in the server; the tenant key stays internal with a default tenant constant. Detail in 5.4.

### 6.4 Workflow engine default (decided: synchronous executor)

- **Synchronous in-process executor.** Small, loses in-flight registrations on a crash and relies on the provisioning-timeout and cleanup sweeps.
- **SQLite-backed job table** with a worker goroutine. More code; real durability for a self-hoster without an external engine.
- **Ship a Temporal adapter here** as well. The SDK is Apache-2.0; the cost is a large dependency in `go.mod`.

Decided for the synchronous executor, with a durable adapter as a plugin. The SQLite job table stays available as a later improvement if self-hosters need more durability. Detail in 5.5.

### 6.5 Operator-auth default (decided: API keys)

- **API keys**: one bootstrap key, key-management routes, admin and member roles for free.
- **Static token file**, no key management. What most single-tenant self-hosted services ship; nothing to rotate or store.
- **Mutual TLS or an external OIDC issuer.** More work; avoids inventing operator credentials at all.

Decided for API keys: the `reject` conformance scenario needs an admin-versus-member gate and API-key roles give one. Detail in 2.8 and 3.7.

### 6.6 How much of the managed tier is open (decided)

Mechanism here and the default registration path; a hosted tier is an importer's. Detail in 2.12 and 5.1.

### 6.7 Storage extension model

- **Decorators and capability interfaces together**, as section 3.5 proposes.
- **Decorators only.** Simpler to reason about; forces the outbox and a provider's lock to become explicit fields on `Deps` rather than things a store may or may not support.
- **Capability interfaces only.**

What decides it: whether optional store behaviour should be discoverable at runtime or declared at assembly.

### 6.8 Process topology for a control plane built on the server

- **In-process.** The importer's binary imports the module; one process. An entitlement gate and idempotency run inside the create transaction.
- **Sidecar only.** The server runs as the published container, unmodified, and the control plane is a separate service talking to it over HTTP and the status-event stream. Requires the entitlement gate and similar checks to become eventually consistent (reserve after the fact, revoke on failure), but guarantees by construction that the service runs exactly what is published.

What decides it: whether the transactional guarantees in 3.11 are worth more than running the published container verbatim. Detail in 3.11 and 3.12.

### 6.9 OpenAPI: one document or two

- **Two documents**, protocol and management, each generated by its own repository. Each generator checks only its own inputs.
- **One merged document** at runtime, which is what console clients want. Someone owns the merge and its freshness gate.
- Both, with the merge as a served view over two sources.

Detail in 5.8.

### 6.10 Router in the public API

- **Expose `chi.Router`** in `RouteGroup`. Pragmatic; keeps the shared middleware chain and `Toolkit`.
- **`Mount(prefix, http.Handler)` only.** Router-agnostic public API; loses `Toolkit` and shared auth middleware unless they are re-expressed as plain `http.Handler` wrappers.
- **Standard-library `http.ServeMux`** (Go 1.22+ pattern matching) instead of chi throughout, making "no third-party router in the public API" a real option.

Detail in 5.7.

### 6.11 What the verifier is

- **A sidecar** the server delegates to when `VERIFIER_URL` is set.
- **A library** the server embeds when it is not.
- **The primary public artefact**, with the server secondary. Protocol adoption might depend more on a trustworthy verifier people can run than on a registry people can run, which would reorder what gets polished and documented first.

What decides it: which artefact the first external audience actually needs.

### 6.12 Whether the transparency log server is its own project

- **In the server module and binary.** One image, one volume, one process for a self-hoster; the "one image, one volume" requirement holds.
- **A separate project** that appends and serves the log, with the registry keeping only entry preparation and validation and submitting over HTTP. Matches how transparency logs are usually deployed and allows someone other than the registry operator to run a log. Costs a second process in the local harness, an HTTP hop on submission, and a second thing to operate.

What decides it: whether anyone needs to run the log separately from the registry before 1.0. Section 2.6 keeps the package boundary clean so the second option stays a file move.

## 7. Deferred features

### 7.1 Co-signing

Not in the first release. A registry-signed witness JWT over an agent identity with one-time-use `jti` enforcement, served at `POST /api/v1/cosign`. Shipping it is a matter of generating the co-sign Ed25519 key on the volume (2.14) and mounting the route through `WithHandler` (3.2). Until then the route is not mounted and the key is not generated.

## Appendix A. Route inventory

`GET /health`, `/status`, `/version`, `/metrics` (Prometheus); `GET /v1/status/{domain}`; `GET /.well-known/openid-configuration`, `/.well-known/jwks.json`, `/.well-known/dnsid/entity.jwks`, `/.well-known/http-message-signatures-directory`, `/.well-known/openapi.json`; `GET /docs`; `POST /token`; tlog `GET /checkpoint`, `/tile/*`, `/entries/*`, `/dnsid-policy`, `/streams/{fqdn}`; `POST /api/v1/verify`; `/api/v1/api-keys` (create, list, revoke; 2.8); under `/api/v1/agent`: `POST /`, `GET /`, `GET /{fqdn}/status`, `GET /{fqdn}/events`, `POST /{fqdn}/verify`, `/{fqdn}/challenge`, `/{fqdn}/revoke`, `/{fqdn}/retire`, `/{fqdn}/reject`, `/{fqdn}/cancel`, `/{fqdn}/renew`, `/{fqdn}/record`, `/{fqdn}/signature`, `/{fqdn}/republish`, `/{fqdn}/tlog/issuance/prepare`, `/{fqdn}/tlog/key-rotation/prepare`, `/{fqdn}/tlog/events`; host-routed per-agent JWKS, OIDC discovery and Web Bot Auth directory. `POST /api/v1/cosign` is deferred (section 7).
