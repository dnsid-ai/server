# Open DNSid Server

DNSid gives AI agents identities that any service can verify, anchored in DNS and tied to whoever is accountable for them. Open DNSid Server is the registry: it issues those identities, publishes their signed `_dnsid` DNS records, serves their keys and status, and records every lifecycle transition in a C2SP tiled transparency log.

## Quick start

```bash
git clone https://github.com/dnsid-ai/server
cd server
```

### With Go

```bash
make build
bin/dnsid-server serve --listen 127.0.0.1:8080
```

No configuration file is needed. The server runs a disposable local profile: zone `test`, entity `registry.test`, anonymous access, and SQLite, an entity key and DNS records held in memory, lost when it exits. Anonymous access gives anyone who reaches the port full control, so keep it on `127.0.0.1`.

### With Docker

```bash
make up
```

This runs the server with two others: CoreDNS, a DNS server that answers with the records the server publishes, and Caddy, a web server that gets a TLS certificate for each agent's name and serves the agent's URLs over HTTPS:

```bash
dig @127.0.0.1 -p 15353 test SOA
```

State lives in a Docker volume: `make down` stops the stack and keeps it, and `docker compose down -v` starts over. Everything listens on `127.0.0.1`. Set `DNSID_PORT` or `DNSID_DNS_PORT` to move the API and DNS ports; Caddy's `443` cannot move, since agents' URLs name no port, so one stack runs on a machine at a time. [Serve the zones locally](docs/configuration.md#serve-the-zones-locally) describes the stack.

Either way, check that it's running:

```bash
curl -s localhost:8080/health
```

### Step through the conformance suite

With Docker and Go:

```bash
make up CONFORMANCE=1 TUI=1
```

The TUI steps through each scenario, such as requesting an identity, activating it, rotating its key and revoking it, and shows the requests and responses, the agent's state and the DNS records the server published. See [conformance/README.md](conformance/README.md) for suites, reports, filtering, and running against another server.

## How an agent gets an identity

Each identity involves two keys. The agent's operational key belongs to your application, which keeps the private key and sends the server only the public one. The entity key signs the agent's DNS records, tying the agent to whoever is accountable for it; in managed mode, the only mode today, the server holds it.

1. **Request an identity.** The agent sends its public key, as a JWK, to `POST /v2/agent`, through an SDK or the HTTP API.
2. **Authorize issuance.** The server prepares an ISSUANCE entry; the agent countersigns it with its private key and submits it.
3. **Publish.** The server publishes the agent's signed `_dnsid` record and appends the entry to the transparency log, and the agent is `ACTIVE`.
4. **Sign requests.** The agent signs its requests to other services with its private key.
5. **Verify.** A receiving service checks the `_dnsid` record, the keys, the status and the log, alongside the request's signature.

The server also handles key rotation, revocation and retirement. [Example](#example) runs this lifecycle with each SDK.

## Overview

The server implements the DNSid protocol:

- **Protocol surfaces**: signed `_dnsid` TXT records (`v`, `gi`, `ek`, `ku`, `lr`, `su`, `sg`), operational and entity key JWKS, status documents, and agent states from `PROVISIONING` through `ACTIVE`, `REVOKED` and `RETIRED`. See [Surface](docs/surface.md).
- **Lifecycle API**: registration, cancellation, revocation, retirement and key rotation over HTTP, for managed agents.
- **DNS publication**: records are published once the issuance entry is in the pending-entry journal, before it is appended to the log, and withdrawn after revocation or retirement; the `zonefile` plugin writes RFC 1035 master files for BIND, NSD, Knot or CoreDNS. The server does not run a resolver.
- **Transparency log**: a C2SP tiled log (local Tessera or a separate HTTP service) of issuance, key rotation, revocation and retirement, fed by a pending-entry journal that is retried in the background. Back up the key material and `journal.db` together with the store.
- **Configuration**: one YAML file, strict: an unknown field, plugin or setting fails startup. See [Configuration](docs/configuration.md).
- **Plugins**: store (`sqlite`, `postgres`), authentication (`anonymous`, `token`), entity signer (`file`), DNS (`memory`, `zonefile`), log (`tessera`, `remote`) and events (`log`, `none`), each replaceable. See [Add a plugin](docs/plugins.md).
- **Security**: with no authenticator configured, `/v2` refuses every request; `anonymous` grants full access and is for local development; `token` uses separate admin and API tokens.
- **Observability**: JSON or text logs, Prometheus metrics at `/metrics`, `/health` for liveness once the start checks pass, a version endpoint, and one event per lifecycle transition.

## Run in Docker

```bash
docker build -t dnsid-server:dev .
docker run --rm -p 127.0.0.1:8080:8080 dnsid-server:dev
```

For a deployment, mount a configuration file and a volume at `/data`, writable by the image's user `10001`. A deployment also needs resolvable DNS and HTTPS in front of the server, which does not terminate TLS:

```bash
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/dnsid.yaml:/etc/dnsid/config.yaml:ro" -e DNSID_CONFIG=/etc/dnsid/config.yaml \
  -v dnsid-data:/data \
  dnsid-server:dev
```

From source, pass `--config FILE` or set `DNSID_CONFIG`.

For a separate HTTP tlog and witness from a sibling `../tlog` checkout, run `make up-remote CONFORMANCE=1`; see [the Compose instructions](docs/configuration.md#test-with-a-separate-tlog).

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

Verification follows the HTTPS URLs in the agent's `_dnsid` record, and the container does not terminate TLS, so the example runs the server behind Caddy. Stop the Quick start's server first (`make down`, or Ctrl-C for `serve`): the example's stack needs ports 8080, 15353 and 443. `cd examples/sdk-lifecycle && ./run.sh` starts that stack, runs the Go program and removes the stack (`./run.sh py` or `./run.sh ts` for the others); [its README](examples/sdk-lifecycle/README.md) explains the setup.

## Develop

```bash
make lint test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [the documentation index](docs/) for architecture, configuration, plugin, and conformance guidance.

## License

Open DNSid Server is licensed under the Apache License, Version 2.0. See [LICENSE.txt](LICENSE.txt), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
