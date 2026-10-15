# Package map

Four binaries, the packages below, one direction of imports. Everything points at `registry`, and `registry` points at nothing of ours. The conformance runner stands apart: nothing of ours points at it, and it points at nothing of ours.

```
server/
├── cmd/
│   ├── dnsid-server/        main: flags, wiring, serve
│   ├── dnsid-conformance/   main: the runner CLI
│   ├── dnsid/               main: an agent's commands against any registry:
│   │                        register, status, challenge, events, retire, revoke
│   └── dnsid-devenv/        main: up, down, env, reset: dnsid-server as a child
│                            process behind a TLS front and a resolver
├── api/                     openapi.yaml, the reference contract (ADR 0002);
│                            the document only, no Go code
├── client/                  generated client for the reference contract;
│                            for programs that import the module and dnsid
├── registry/                the domain: Agent, states, transitions, challenge,
│                            record build and sign, events, executor,
│                            Store and DNSProvider interfaces,
│                            memory Store, memory DNSProvider
├── server/                  HTTP: ServeMux, host routing, auth middleware,
│                            API handlers (generated routing and types),
│                            agent and zone host handlers,
│                            log read handlers, OIDC, API keys,
│                            Authenticator interface, anonymous and key authenticators
├── tlog/                    tessera wrapper: append, checkpoint, tiles
├── sqlite/                  Store on SQLite
├── dnsserver/               local nameserver over the memory DNSProvider
├── dnsprovider/
│   ├── coredns/             DNSProvider writing zone files
│   ├── route53/             DNSProvider on the AWS SDK (the only AWS import)
│   └── namecom/             DNSProvider on the Name.com API
├── storetest/               the Store contract every store passes; imports registry only
├── dnsprovidertest/         the DNSProvider contract every provider passes; imports registry only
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
client ──► oapi-codegen/runtime              (generated from api/openapi.yaml)
registry ──► tlog, dnsid-go
tlog ──► tessera

sqlite ──► registry           (implements registry.Store)
storetest ──► registry        (every Store's tests run it)
dnsprovidertest ──► registry  (every DNSProvider's tests run it)
dnsprovider/* ──► registry    (implement registry.DNSProvider)
dnsserver ──► registry        (reads the memory provider)

cmd/dnsid-conformance ──► conformance, conformance/scenarios, buildinfo
cmd/dnsid ──► client, buildinfo, dnsid-go            (never server or registry)
cmd/dnsid-devenv ──► buildinfo, miekg/dns             (runs the dnsid-server binary; never server, registry or client)
conformance/scenarios ──► conformance, dnsid-go   (never server or registry)
conformance ──► nothing of ours                    (standard library only)
```

## Rules

- **`registry` is the only package with domain logic.** It defines the two interfaces it consumes, `Store` and `DNSProvider`, and ships the memory implementation of each, so a `registry` test needs no other package. The memory store is the local profile's store, not a test double.
- **`server` is HTTP only.** It translates requests to `registry` calls and back, and serves the log's read surface from `tlog`. `Authenticator` lives here because `server` is its only consumer. API keys stay here until they outgrow it. The reference contract's types, `ServerInterface` and `ServeMux` registration are generated into `server/openapi.gen.go` from `api/openapi.yaml`; the handlers are the methods that implement the interface. The spec surface and the OIDC discovery document stay hand-written beside them.
- **`client` is generated and depends on nothing of ours.** It is the Go client of the reference contract for programs that import the module; the conformance runner does not use it, so a scenario still proves the wire from a client's own view.
- **A package exists only to isolate a dependency or to implement an interface.** `tlog` isolates tessera, `sqlite` the driver, `dnsserver` the DNS library, each provider its client. None of them know about `server`.
- **`conformance` is a client.** The harness in `conformance` needs only the standard library; the scenarios in `conformance/scenarios` add dnsid-go, which is how a relying party reads a registry. Neither imports server code, so the runner stays a black-box test: a scenario declares its own view of the wire even when the server has an identical type. `cmd/dnsid-conformance` is the one place that joins the catalogue to the harness. The depguard rule in `.golangci.yml` exists to enforce that black-box nature: it refuses an import of any other package of ours from under `conformance`, so the runner can only ever know what a client knows.
- **`main` is the only place that knows all of them.** Flags choose a store and a provider, and `main` hands the concrete values to `server.New`.

Left out on purpose: no `model`, `auth`, `keys` or `verify` packages, and `api/` is a directory of one document, not a Go package. Types live where they are used. If OIDC or API keys grow enough to need their own names, they split out of `server` with the same rule: they import `registry`, and only `server` and `main` import them.
