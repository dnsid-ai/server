# Package map

Ten packages, three binaries, one direction of imports. Everything points at `registry`, and `registry` points at nothing of ours.

```
server/
├── cmd/
│   ├── dnsid-server/        main: flags, wiring, serve
│   ├── dnsid-conformance/   main: the runner CLI
│   └── dnsid-devenv/        main: up, down, env, reset
├── registry/                the domain: Agent, states, transitions, challenge,
│                            record build and sign, events, executor,
│                            Store and DNSProvider interfaces,
│                            memory Store, memory DNSProvider
├── server/                  HTTP: ServeMux, host routing, auth middleware,
│                            API handlers, agent and zone host handlers,
│                            log read handlers, OIDC, API keys,
│                            Authenticator interface, anonymous and key authenticators
├── tlog/                    tessera wrapper: append, checkpoint, tiles
├── sqlite/                  Store on SQLite
├── dnsserver/               local nameserver over the memory DNSProvider
├── dnsprovider/
│   ├── coredns/             DNSProvider writing zone files
│   ├── route53/             DNSProvider on the AWS SDK (the only AWS import)
│   └── namecom/             DNSProvider on the Name.com API
├── conformance/             scenarios, suites, report; imports dnsid-go only
└── buildinfo/
```

## Imports

Arrows mean "imports".

```
cmd/dnsid-server ──► server, registry, tlog, sqlite, dnsserver, dnsprovider/*, buildinfo

server ──► registry, tlog, dnsid-go
registry ──► tlog, dnsid-go
tlog ──► tessera

sqlite ──► registry           (implements registry.Store)
dnsprovider/* ──► registry    (implement registry.DNSProvider)
dnsserver ──► registry        (reads the memory provider)

cmd/dnsid-conformance ──► conformance
conformance ──► dnsid-go      (never server or registry)
```

## Rules

- **`registry` is the only package with domain logic.** It defines the two interfaces it consumes, `Store` and `DNSProvider`, and ships the memory implementation of each, so a `registry` test needs no other package. The memory store is the local profile's store, not a test double.
- **`server` is HTTP only.** It translates requests to `registry` calls and back, and serves the log's read surface from `tlog`. `Authenticator` lives here because `server` is its only consumer. API keys stay here until they outgrow it.
- **A package exists only to isolate a dependency or to implement an interface.** `tlog` isolates tessera, `sqlite` the driver, `dnsserver` the DNS library, each provider its client. None of them know about `server`.
- **`conformance` is a client.** It shares nothing with the server but dnsid-go, which is how it stays a black-box test.
- **`main` is the only place that knows all of them.** Flags choose a store and a provider, and `main` hands the concrete values to `server.New`.

Left out on purpose: no `model`, `api`, `auth`, `keys` or `verify` packages. Types live where they are used. If OIDC or API keys grow enough to need their own names, they split out of `server` with the same rule: they import `registry`, and only `server` and `main` import them.
