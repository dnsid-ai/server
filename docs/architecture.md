# Package map

Fifteen packages, three binaries, one direction of imports. Everything points at `registry`, and `registry` points at nothing of ours but `crypto`. The conformance runner, the generated `server/generated` package, `config` and `crypto` stand apart: nothing of ours points at the runner, and `server/generated`, `config` and `crypto` point at nothing of ours.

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
├── crypto/                  the check on an Ed25519 public key or signature
│                            point that the standard library leaves to the
│                            caller; the only edwards25519 import
├── registry/                the domain: Agent, states, transitions, challenge,
│                            record build and sign, events, executor,
│                            Store and DNSProvider interfaces,
│                            memory DNSProvider
├── server/                  HTTP: ServeMux, host routing, auth middleware,
│   │                        API handlers, agent and zone host handlers,
│   │                        log read handlers, OIDC, API keys,
│   │                        Authenticator interface, anonymous and key authenticators
│   └── generated/           the Go form of the contract, generated from
│                            api/openapi.yaml: types, StrictServerInterface,
│                            adapter, route registration and the embedded
│                            document; server implements it
├── tlog/                    tessera wrapper: append, checkpoint, tiles
├── storetest/               the Store contract: Run drives any Store through
│                            what registry relies on
├── sqlite/                  Store on SQLite; a file under /data, or :memory:
│                            for the local profile
├── dnsserver/               local nameserver over the memory DNSProvider
├── dnsprovider/
│   ├── coredns/             DNSProvider writing zone files
│   ├── route53/             DNSProvider on the AWS SDK (the only AWS import)
│   └── namecom/             DNSProvider on the Name.com API
├── conformance/             the runner's harness: Scenario, Step, Target,
│   │                        Run, Report, List; standard library only
│   └── scenarios/           the catalogue of scenarios; imports the harness
│                            and dnsid-go only
└── buildinfo/
```

## Imports

Arrows mean "imports".

```
cmd/dnsid-server ──► config, server, registry, tlog, sqlite, dnsserver, dnsprovider/*, buildinfo
config ──► yaml                                    (nothing of ours)

server ──► registry, tlog, dnsid-go, server/generated, nethttp-middleware, kin-openapi
server/generated ──► oapi-codegen/runtime, kin-openapi (nothing of ours)
registry ──► crypto, tlog, dnsid-go
crypto ──► edwards25519                            (nothing of ours)
tlog ──► tessera

storetest ──► registry        (the contract every Store passes)
sqlite ──► registry           (implements registry.Store)
dnsprovider/* ──► registry    (implement registry.DNSProvider)
dnsserver ──► registry        (reads the memory provider)

cmd/dnsid-conformance ──► conformance, conformance/scenarios, buildinfo
conformance/scenarios ──► conformance, dnsid-go   (never server or registry)
conformance ──► nothing of ours                    (standard library only)
```

## Rules

- **`registry` is the only package with domain logic.** It defines the two interfaces it consumes, `Store` and `DNSProvider`, and ships the memory `DNSProvider`. `Store` has one implementation, `sqlite`: the local profile opens it at `:memory:` and a persistent deployment at a file under the data directory, so the memory store is the same code as the durable one and not a test double, and a `registry` test that needs a store opens it at `:memory:` too. `storetest.Run` is the one suite every `Store` passes; only test files import it, so it sits beside `registry` without joining the runtime graph.
- **`server` is HTTP only.** It translates requests to `registry` calls and back, and serves the log's read surface from `tlog`. `Authenticator` lives here because `server` is its only consumer. API keys stay here until they outgrow it. The reference contract's types, `StrictServerInterface` and route registration are generated from `api/openapi.yaml` into `server/generated`, the one package nested under another. The handlers are the methods of the struct `New` builds; each contract route validates its request against the document before its handler runs; the spec surface is hand-written (ADR 0002).
- **`server/generated` is exported for importers.** Nothing in it is written by hand. It depends on nothing else of ours and not on dnsid-go, so a program that imports the module can implement the contract with its own handlers and register them on its own mux, or add routes beside the server's. No client is generated. The conformance runner never uses it.
- **A package exists only to isolate a dependency or to implement an interface.** `tlog` isolates tessera, `sqlite` the driver, `dnsserver` the DNS library, each provider its client, `config` the YAML library. None of them know about `server`.
- **`conformance` is a client.** The harness in `conformance` needs only the standard library; the scenarios in `conformance/scenarios` add dnsid-go, which is how a relying party reads a registry. Neither imports server code, so the runner stays a black-box test: a scenario declares its own view of the wire even when the server has an identical type. `cmd/dnsid-conformance` is the one place that joins the catalogue to the harness. The depguard rule in `.golangci.yml` exists to enforce that black-box nature: it refuses an import of any other package of ours from under `conformance`, so the runner can only ever know what a client knows.
- **`main` is the only place that knows all of them.** The configuration file (ADR 0003) names a plugin per replaceable part; `main` holds a table per part from plugin name to constructor, decodes the block through `config.Plugin.Decode` into the `Config` struct the implementation's package exports, and hands the concrete values to `server.New`. An implementation package therefore declares its settings with YAML tags and never imports the YAML library. `--listen` and `--config` are the only flags; with no file `main` builds the local profile itself. To add an entry, see [Add a plugin](plugins.md); for the file's fields, see [Configuration](configuration.md).

Left out on purpose: no `model`, `auth`, `keys` or `verify` packages. Types live where they are used; `server/generated` is not a types package but the Go form of the contract, and `api/` holds only the document. If OIDC or API keys grow enough to need their own names, they split out of `server` with the same rule: they import `registry`, and only `server` and `main` import them.
