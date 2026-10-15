# Package map

Thirteen packages, three binaries, one direction of imports. Everything points at `registry`, and `registry` points at nothing of ours. The conformance runner and the generated client stand apart: nothing of ours points at either, and neither points at anything of ours.

```
server/
├── api/                     openapi.yaml, the reference contract (ADR 0002);
│                            no Go code
├── cmd/
│   ├── dnsid-server/        main: flags, wiring, serve
│   ├── dnsid-conformance/   main: the runner CLI
│   └── dnsid-devenv/        main: up, down, env, reset
├── registry/                the domain: Agent, states, transitions, challenge,
│                            record build and sign, events, executor,
│                            Store and DNSProvider interfaces,
│                            memory DNSProvider
├── server/                  HTTP: ServeMux, host routing, auth middleware,
│                            API handlers, agent and zone host handlers,
│                            log read handlers, OIDC, API keys,
│                            Authenticator interface, anonymous and key authenticators;
│                            types, ServerInterface and route registration
│                            generated from api/openapi.yaml
├── client/                  Go client for the reference contract, generated
│                            from api/openapi.yaml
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
cmd/dnsid-server ──► server, registry, tlog, sqlite, dnsserver, dnsprovider/*, buildinfo

server ──► registry, tlog, dnsid-go, oapi-codegen/runtime
client ──► dnsid-go, oapi-codegen/runtime          (nothing of ours)
registry ──► tlog, dnsid-go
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

- **`registry` is the only package with domain logic.** It defines the two interfaces it consumes, `Store` and `DNSProvider`, and ships the memory `DNSProvider`, so a `registry` test needs no other package. `Store` has one implementation, `sqlite`: the local profile opens it at `:memory:` and a persistent deployment at a file under the data directory, so the memory store is the same code as the durable one and not a test double. `storetest.Run` is the one suite every `Store` passes; only test files import it, so it sits beside `registry` without joining the runtime graph.
- **`server` is HTTP only.** It translates requests to `registry` calls and back, and serves the log's read surface from `tlog`. `Authenticator` lives here because `server` is its only consumer. API keys stay here until they outgrow it. The reference contract's types, `ServerInterface` and route registration are generated from `api/openapi.yaml` into `server/openapi.gen.go`; the handlers are the methods of the struct `New` builds, and the spec surface is hand-written (ADR 0002).
- **`client` is for importers.** It is generated from the same document, depends on nothing else of ours (its shared shapes are dnsid-go's types), and is what `cmd/dnsid-devenv` and programs that import the module call. The conformance runner never uses it.
- **A package exists only to isolate a dependency or to implement an interface.** `tlog` isolates tessera, `sqlite` the driver, `dnsserver` the DNS library, each provider its client. None of them know about `server`.
- **`conformance` is a client.** The harness in `conformance` needs only the standard library; the scenarios in `conformance/scenarios` add dnsid-go, which is how a relying party reads a registry. Neither imports server code, so the runner stays a black-box test: a scenario declares its own view of the wire even when the server has an identical type. `cmd/dnsid-conformance` is the one place that joins the catalogue to the harness. The depguard rule in `.golangci.yml` exists to enforce that black-box nature: it refuses an import of any other package of ours from under `conformance`, so the runner can only ever know what a client knows.
- **`main` is the only place that knows all of them.** Flags choose a store and a provider, and `main` hands the concrete values to `server.New`.

Left out on purpose: no `model`, `api`, `auth`, `keys` or `verify` packages. Types live where they are used; `api/` holds the OpenAPI document and no Go code. If OIDC or API keys grow enough to need their own names, they split out of `server` with the same rule: they import `registry`, and only `server` and `main` import them.
