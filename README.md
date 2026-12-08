# Open DNSid Server

Open DNSid Server is a registry for issuing, publishing, and managing DNS-anchored identities for agents. It publishes signed `_dnsid` DNS records, exposes operational and entity keys, maintains agent lifecycle state, and records transitions in a C2SP-compatible tiled transparency log.

## Overview

The server implements the DNSid protocol:

- **Protocol surfaces**: signed `_dnsid` TXT records (`v`, `gi`, `ek`, `ku`, `lr`, `su`, `sg`), operational and entity key JWKS, status documents, and agent states from `PROVISIONING` through `ACTIVE`, `REVOKED` and `RETIRED`. See [Surface](docs/surface.md).
- **Lifecycle API**: registration, cancellation, revocation, retirement and key rotation over HTTP, for managed agents.
- **DNS publication**: records are published once the issuance entry is in the pending-entry journal, before it is appended to the log, and withdrawn after revocation or retirement; the `zonefile` plugin writes RFC 1035 master files for BIND, NSD, Knot or CoreDNS. The server does not run a resolver.
- **Transparency log**: a C2SP tiled log (Tessera) of issuance, key rotation, revocation and retirement, fed by a pending-entry journal that is retried in the background. Back up the key material and `journal.db` together with the store.
- **Configuration**: one YAML file, strict: an unknown field, plugin or setting fails startup. See [Configuration](docs/configuration.md).
- **Plugins**: store (`sqlite`), authentication (`anonymous`, `token`), entity signer (`file`), DNS (`memory`, `zonefile`), log (`tessera`) and events (`log`, `none`), each replaceable. See [Add a plugin](docs/plugins.md).
- **Security**: with no authenticator configured, `/v2` refuses every request; `anonymous` grants full access and is for local development; `token` uses separate admin and API tokens.
- **Observability**: JSON or text logs, Prometheus metrics at `/metrics`, `/health` for liveness once the start checks pass, a version endpoint, and one event per lifecycle transition.

## Run

```bash
docker build -t dnsid-server:dev .
docker run --rm -p 127.0.0.1:8080:8080 dnsid-server:dev
curl -f http://127.0.0.1:8080/health
```

With no configuration file the server runs the local development profile: zone `test`, entity `registry.test`, anonymous authentication, and SQLite and an entity key held in memory, lost when it exits. For a deployment, mount a configuration file and a volume at `/data`, writable by the image's user `10001`:

```bash
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/dnsid.yaml:/etc/dnsid/config.yaml:ro" -e DNSID_CONFIG=/etc/dnsid/config.yaml \
  -v dnsid-data:/data \
  dnsid-server:dev
```

From source: `make build && bin/dnsid-server serve`, with `--config FILE` or `DNSID_CONFIG` for a configuration file.

## Local zone development

The repository Compose stack runs the server beside CoreDNS:

```bash
make up
dig @127.0.0.1 -p 15353 test SOA
dig @127.0.0.1 -p 15353 _dnsid.agent.test TXT
dig @127.0.0.1 -p 15353 agent.test A
```

The API is available on `127.0.0.1:8080`, while CoreDNS listens on `127.0.0.1:15353`. Override `DNSID_PORT` or `DNSID_DNS_PORT` if needed.

Run the conformance suites against the local stack:

```bash
go run ./cmd/dnsid-conformance \
  --base-url http://127.0.0.1:8080 \
  --resolver 127.0.0.1:15353
```

See [conformance/README.md](conformance/README.md) for suites, reports, filtering, and interactive mode.

## Example

The DNSid SDKs work with this server through their `/v2` registry clients. [`examples/sdk-lifecycle`](examples/sdk-lifecycle) takes an agent through its lifecycle with [dnsid-go](https://github.com/dnsid-ai/dnsid-go), [dnsid-py](https://github.com/dnsid-ai/dnsid-py) and [dnsid-ts](https://github.com/dnsid-ai/dnsid-ts): create its identity, verify it, revoke it, and see verification fail. The Go version's core, with error handling left out:

```go
registry, _ := dnsid.NewRegistryClientWithOptions("http://localhost:8080",
	dnsid.WithRegistryAPI(dnsid.RegistryAPIV2))

// 1. Create: register the name and key, countersign the ISSUANCE entry, submit it.
created, _ := registry.CreateAgent(ctx, &dnsid.CreateAgentRequest{Domain: fqdn, PublicKey: keys.JWK()})
prepared, _ := registry.PrepareIssuance(ctx, fqdn, "")
// ... countersign prepared.EntryBytes with the agent's key (c2sptlog) ...
registry.SubmitPreparedEvent(ctx, fqdn, entry, "", nil)
registry.WaitForStatus(ctx, fqdn, []string{"ACTIVE"}, nil)

// 2. Verify: resolve _dnsid and check the record, its keys, its status and the log.
verified, _ := verifier.VerifyDomain(ctx, fqdn)

// 3. Revoke, then 4. verify again: now it fails.
registry.RevokeAgent(ctx, fqdn, &dnsid.RevokeAgentRequest{AgentID: created.ID, Reason: dnsid.RegistryRevocationReasonOwnerRequest})
_, err := verifier.RefreshDomain(ctx, fqdn, dnsid.VerifyDomainOpts{})
```

Verification follows the HTTPS URLs in the agent's `_dnsid` record, and the container does not terminate TLS, so the example runs the server behind Caddy. `cd examples/sdk-lifecycle && ./run.sh` starts that stack, runs the Go program and removes the stack (`./run.sh py` or `./run.sh ts` for the others); [its README](examples/sdk-lifecycle/README.md) explains the setup.

## Develop

```bash
make lint test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [the documentation index](docs/) for architecture, configuration, plugin, and conformance guidance.

## License

Open DNSid Server is licensed under the Apache License, Version 2.0. See [LICENSE.txt](LICENSE.txt), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
