# Package map

Three binaries, one direction of imports. Everything points at `registry`, and `registry` points at nothing of ours but `crypto`. The conformance runner, the generated `server/generated` package, `config` and `crypto` stand apart: nothing of ours points at the runner, the runner points at nothing of ours but `crypto`, and `server/generated`, `config` and `crypto` point at nothing of ours.

```
server/
├── api/                     openapi.yaml, the reference contract (ADR 0002);
│                            no Go code
├── cmd/
│   ├── dnsid-server/        main: the configuration file, a table per replaceable
│   │                        part from plugin name to constructor, wiring, serve
│   ├── dnsid-conformance/   main: the runner CLI
│   └── dnsid-devenv/        main: up, down, env, reset
├── config/                  the configuration file (ADR 0003): the server's
│                            own settings, and a name plus an uninterpreted
│                            config block per plugin, one for each
│                            replaceable part; the only YAML import
├── crypto/                  the protocol's hashes, the table of signature
│                            algorithms a key may declare (EdDSA, ES256)
│                            with each one's key check and verification, a
│                            log entry's signature check, and the check on
│                            an Ed25519 point that the standard library
│                            leaves to the caller; the only edwards25519
│                            import, and the one package of ours the
│                            conformance runner imports
├── registry/                the domain: Agent, states, transitions,
│                            record build and sign, the record's hosts,
│                            the agent's stream and its ISSUANCE
│                            preparation and activation, revoke,
│                            cancel and retire with the REVOCATION or
│                            RETIREMENT entry chained to the agent's
│                            chain head, executor,
│                            Store, DNSProvider, EntitySigner,
│                            TransparencyLog, EventSink and Journal
│                            interfaces, the event of each
│                            transition, the one log write path,
│                            Run, which drives the resume pending
│                            process and appends acknowledged
│                            entries, the memory
│                            Journal and the log event sink
│   └── journal/             the pending-entry journal on SQLite:
│                            journal.db under the data directory
├── server/                  HTTP: ServeMux, host routing, auth and body
│   │                        limit middleware, API handlers, agent and
│   │                        zone host handlers, log read and write
│   │                        handlers, OIDC,
│   │                        Authenticator interface and the roles,
│   │                        the error codes
│   └── generated/           the Go form of the contract, generated from
│                            api/openapi.yaml: types, StrictServerInterface,
│                            adapter, route registration and the embedded
│                            document; server implements it
├── components/              the implementations of the replaceable parts:
│   │                        components/<part>/<plugin>, with what a part's
│   │                        plugins share and its contract test in
│   │                        components/<part>; hooks.go holds the optional
│   │                        hooks any plugin may implement, LoggerApplier
│   │                        and MetricsProvider
│   ├── auth/                the authenticator plugins, the one part whose
│   │   │                    plugins import server, for the types
│   │   │                    Authenticator names
│   │   ├── anonymous/       server.Authenticator accepting every request,
│   │   │                    for the local profile
│   │   └── token/           server.Authenticator over an admin and a user
│   │                        token in files under the data directory
│   ├── store/               what the store's plugins share:
│   │   │                    ErrMigrationFailed
│   │   ├── postgres/        registry.Store on a Postgres database, for a
│   │   │                    deployment that keeps its agents off the volume
│   │   ├── sqlite/          registry.Store on SQLite; a file under /data,
│   │   │                    or :memory: for the local profile
│   │   └── storetest/       the Store contract: Run drives any Store
│   │                        through what registry relies on
│   ├── signer/              what every signer plugin shares: the Ed25519
│   │   │                    key that signs and its public JWK
│   │   ├── file/            registry.EntitySigner over a private JWK file
│   │   │                    under the data directory
│   │   └── memory/          registry.EntitySigner over a key generated at
│   │                        start, for the local profile alone; in no
│   │                        table, so no file selects it
│   ├── dns/                 what every DNS provider plugin shares: name
│   │   │                    normalisation and the record-set check
│   │   ├── dnsprovidertest/ the DNSProvider contract: Run drives any
│   │   │                    provider and reads its records back
│   │   ├── memory/          registry.DNSProvider holding zones and records
│   │   │                    in the process, for the local profile and tests
│   │   ├── zonefile/        registry.DNSProvider writing RFC 1035 zone files
│   │   │                    for a nameserver to load (the only miekg/dns
│   │   │                    import)
│   │   ├── route53/         registry.DNSProvider on the AWS SDK (the only
│   │   │                    AWS import)
│   │   └── namecom/         registry.DNSProvider on the Name.com API
│   └── tlog/                what every transparency log plugin shares: the
│       │                    prefix and scope check, the log and witness
│       │                    key files, the witness's cosignature, the
│       │                    policy document
│       ├── tessera/         local POSIX log: append, bounded recovery scans,
│       │                    direct indexed reads, a cosigned checkpoint
│       │                    and tiled read surface
│       └── remote/          HTTP submissions, verified inclusion and tiled reads
├── testkeys/                the key material tests share: pre-generated JWKs
│                            under keys/, loaded by file name
├── conformance/             the feature files under features/<suite>/, the
│   │                        step definitions and the Target; godog and
│   │                        dnsid-go only
│   ├── conformancetest/     what the runner's tests share: a TLS front
│   │                        standing in for the proxy on the record's
│   │                        hosts
│   └── tui/                 the runner's --tui: godog hooks that pause
│                            before each step and read the state, the
│                            agent's DNS records and the log after it, a
│                            recording RoundTripper on the Target, a
│                            StateSource read over HTTP and the resolver;
│                            and the explore subcommand's log browser; the
│                            only bubbletea import
└── buildinfo/
```

## Imports

Arrows mean "imports".

```
cmd/dnsid-server ──► config, server, registry, registry/journal, components, components/*/*, buildinfo
config ──► yaml                                    (nothing of ours)

server ──► registry, dnsid-go, tessera/api/layout, server/generated, nethttp-middleware, kin-openapi, client_golang
server/generated ──► oapi-codegen/runtime, kin-openapi (nothing of ours)
registry ──► crypto, dnsid-go, go-freelru, client_golang
crypto ──► dnsid-go, edwards25519                  (nothing of ours)
components/tlog ──► dnsid-go, formats, sumdb/note     (nothing of ours)
components/tlog/tessera ──► components/tlog, dnsid-go, tessera
components/tlog/remote ──► components/tlog, dnsid-go, tessera/api, net/http
(both implement registry.TransparencyLog and server.TransparencyLogReader without importing their consumers)

components/store/storetest ──► registry, testkeys  (the contract every Store passes)
components/dns/dnsprovidertest ──► components/dns, registry  (the contract every DNSProvider passes)
testkeys ──► crypto, testify   (only test files and storetest import it)
components ──► client_golang                     (nothing of ours)
components/store ──► (nothing of ours)
components/store/sqlite ──► components/store, registry  (implements registry.Store)
components/store/postgres ──► components/store, config, registry, pgx  (implements registry.Store; config for Secret)
registry/journal ──► registry, sqlite driver  (implements registry.Journal)
components/auth/* ──► server                  (implement server.Authenticator)
components/signer ──► registry
components/signer/* ──► components/signer       (implement registry.EntitySigner)
components/dns ──► registry
components/dns/* ──► components/dns, registry  (implement registry.DNSProvider)

cmd/dnsid-conformance ──► conformance, conformance/tui, godog, buildinfo
conformance ──► crypto, godog, dnsid-go, transparency-dev/formats, x/mod/sumdb/note  (never server or registry)
conformance/tui ──► conformance, godog, dnsid-go, bubbletea
conformance/conformancetest ──► testify   (only test files import it)
```

## Rules

- **`registry` is the only package with domain logic.** It defines the interfaces it consumes, `Store`, `DNSProvider`, `EntitySigner` and `TransparencyLog`, and `New` requires a store, a signer, a DNS provider and a transparency log, so it ships no implementation of them; `main` supplies the defaults. `Store` has two implementations. `components/store/sqlite` is the default: the local profile opens it at `:memory:` and a persistent deployment at a file under the data directory, so the memory store is the same code as the durable one and not a test double, and a `registry` test that needs a store opens it at `:memory:` too. `components/store/postgres` keeps the agents in a Postgres database instead. `storetest.Run` is the one suite every `Store` passes; only test files import it, so it sits beside the stores under `components/store` without joining the runtime graph. `dnsprovidertest.Run` is the one suite every `DNSProvider` passes, and sits beside the providers under `components/dns` the same way. The `Journal` contract is a test file in `registry/journal`, which runs it against the SQLite journal and the registry's memory journal, the only two. `testkeys` is the same kind of package: the JWKs tests share, pre-generated under `testkeys/keys/` and loaded by file name, so a test reads as `ed25519-bare` rather than as base64 and every package checks the same keys. A test generates a key only when freshness is the point, as the conformance runner's agent does; the runner cannot import `testkeys`, so it keeps the copies it needs under `conformance/testdata/keys/`.
- **`server` is HTTP only.** It translates requests to `registry` calls and back, and serves the log's read surface through `TransparencyLogReader`, the reader it defines and `components/tlog/tessera` satisfies; tessera's `api/layout` package parses the tile paths. `Authenticator` and the roles live here because `server` is their only consumer, and `New` reads the role each route needs from the embedded document's `x-dnsid-role`; the plugins are under `components/auth`. `New` returns one `http.Handler`, which a program that serves routes of its own mounts at the root of its own router. Every error code a handler answers is a constant in `server/errorcodes.go` (see [Surface](surface.md#error-codes)). The reference contract's types, `StrictServerInterface` and route registration are generated from `api/openapi.yaml` into `server/generated`. The handlers are the methods of the struct `New` builds; each contract route validates its request against the document before its handler runs; the spec surface is hand-written (ADR 0002).
- **`server/generated` is exported for importers.** Nothing in it is written by hand. It depends on nothing else of ours and not on dnsid-go, so a program that imports the module can implement the contract with its own handlers and register them on its own mux, or add routes beside the server's. No client is generated. The conformance runner never uses it.
- **A package exists only to isolate a dependency or to implement an interface.** `components/tlog/tessera` isolates tessera, `components/store/sqlite` and `registry/journal` the SQLite driver, `components/store/postgres` pgx, `components/dns/zonefile` the DNS library, each other provider its client, `config` the YAML library for the configuration file. The memory provider, the two signers and the two authenticators isolate nothing and implement an interface. None of them know about `server`, except the authenticators under `components/auth`, which import it for `Principal`, the roles and `Authenticator`, as a signer imports `registry`; `server` imports no plugin.
- **A plugin lives at `components/<part>/<plugin>`.** The part's directory is named for its block in the configuration file, so every implementation of a part is in one place. What a part's plugins share sits in `components/<part>`, with the part's contract test under it, and a new plugin imports the shared code instead of copying it from a neighbour. This is the one place packages nest two levels deep; elsewhere a package is one level deep unless it is generated or isolates a dependency of its parent, as `server/generated`, `registry/journal` and `conformance/tui` do, or holds code its parent's tests share, as `conformance/conformancetest` does. The optional hooks a plugin of any part can implement, such as `LoggerApplier`, are in `components` itself, and a plugin satisfies one without importing it.
- **`conformance` is a client.** It holds Gherkin feature files and the step definitions that play the agent with dnsid-go, which is how a relying party reads a registry; `cmd/dnsid-conformance` runs them under godog. Nothing in it imports server code but `crypto`, so the runner stays a black-box test: a step declares its own view of the wire even when the server has an identical type. `crypto` is the exception because its hashes and its checks are the protocol's own, each pinned to the specification's vectors in its tests, so the runner and the server compute them once. The depguard rules in `.golangci.yml` enforce this: one refuses an import of any other package of ours from under `conformance`, and one keeps `crypto` free of server code, so the runner can only ever know what a client knows. `conformance/tui` sits under it for the same reason: the `--tui` flag reads the server's state and its log through the server's HTTP surface, as the steps do, behind a `StateSource` interface the TUI defines, so it runs against any registry the runner does. The `explore` subcommand's log browser is there too, reading the log as a relying party does. It is a nested package, like `server/generated`, so that the terminal library stays out of the import graph of `conformance` itself.
- **`main` is the only place that knows all of them.** The configuration file (ADR 0003) names a plugin per replaceable part; `main` holds a table per part from plugin name to constructor, decodes the block through `config.Plugin.Decode` into the `Config` struct the implementation's package exports, and hands the concrete values to `server.New`. It hands its one logger to the registry and to every built part that implements the optional `ApplyLogger` hook (see [Add a plugin](plugins.md#log-through-the-servers-logger)). An implementation package therefore declares its settings with YAML tags and never imports the YAML library. `--listen` and `--config` are the only flags; with no file `main` builds the local profile itself. To add an entry, see [Add a plugin](plugins.md); for the file's fields, see [Configuration](configuration.md).

Left out on purpose: no top-level `model`, `auth`, `keys` or `verify` packages. Types live where they are used; `server/generated` is not a types package but the Go form of the contract, and `api/` holds only the document. If OIDC grows enough to need its own name, it splits out of `server` with the same rule: it imports `registry`, and only `server` and `main` import it.
