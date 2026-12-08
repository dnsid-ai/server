# Open DNSid Server

Open DNSid Server is a registry for issuing, publishing, and managing DNS-anchored identities for agents. It publishes signed `_dnsid` DNS records, exposes operational and entity keys, maintains agent lifecycle state, and records transitions in a C2SP-compatible tiled transparency log.

## Overview

The server implements the DNSid protocol and provides:

- Managed agent lifecycles
- Signed `_dnsid` TXT records and operational/entity key documents
- A transparency log for issuance, key rotation, revocation, and retirement
- HTTP APIs for registration, status, lifecycle operations, and key rotation
- SQLite persistence and a retrying pending-entry journal
- Prometheus metrics, structured logging, and health/version endpoints
- Replaceable plugins for storage, authentication, signing, DNS, logging, and event handling
- A local CoreDNS environment and black-box conformance runner

## Feature Highlights

### Protocol surfaces

- Publishes canonical, signed `_dnsid` TXT records containing `v`, `gi`, `ek`, `ku`, `lr`, `su`, and `sg`.
- Serves agent operational keys and the registry entity key through JWKS endpoints.
- Exposes agent status documents and tiled transparency-log resources.
- Supports agent states from `PENDING` through `ACTIVE`, `REVOKED`, and `RETIRED`.
- Implements registration, cancellation, revocation, retirement, key rotation, and managed lifecycle operations.

See [Surface](docs/surface.md) for the complete protocol and API surface.

### Configurable components

The server uses one YAML configuration file with a strict top-level schema. Plugin blocks select replaceable implementations:

| Component | Built-in plugins |
|---|---|
| Store | `sqlite` |
| Authentication | `anonymous`, `token` |
| Entity signer | `file` |
| DNS provider | `memory`, `zonefile` |
| Transparency log | `tessera` |
| Event sink | `log`, `none` |

Example:

```yaml
listen: :8080
data: /data
zone: agents.example.com
entity: example.com
external_url: https://registry.example.com

store:
  name: sqlite
  config:
    path: /data/registry.db

auth:
  name: token

signer:
  name: file
```

Configuration is strict: unknown fields, plugin names, or plugin settings fail startup instead of silently falling back to defaults.

See [Configuration](docs/configuration.md) for managed zones, request limits, logging, metrics, backups, containers, and plugin settings.

### DNS publication

- The DNS provider determines whether a managed zone exists.
- The zonefile plugin emits RFC 1035 master files for BIND, NSD, Knot, and CoreDNS.
- `_dnsid` TXT records are published once the issuance entry is in the pending-entry journal, before it is appended to the log.
- Address records are published as `A`, `AAAA`, or `CNAME` entries according to the configured external URL.
- Records are withdrawn after agent revocation or retirement.

The server manages DNS records but does not run a DNS resolver itself.

### Transparency and recovery

- Uses Tessera as a C2SP tiled transparency log.
- Persists pending entries in `journal.db` until store and DNS operations complete.
- Automatically retries pending entries in the background.
- Verifies that restored logs cover the highest completed journal index before listening.
- Provides journal and recovery warnings that can trigger Prometheus alerts.

Key material and `journal.db` must be backed up together with the store.

### Authentication and security

- Deployment files with no authenticator refuse every `/v2` request.
- The `anonymous` plugin grants full API access and is primarily for local development.
- The `token` plugin uses separate admin and API tokens stored under `data`.
- Token files must be readable by the server and cannot permit group or other access.
- Request bodies are limited using a configurable byte limit.
- Error codes are stable, lower case and spelled the same on every route.

### Observability

- Structured JSON or text logs
- Prometheus metrics at `/metrics`
- `/health` for liveness, answered only after the start checks pass
- HTTP request counters and latency histograms
- Log-entry, journal, and pending-entry gauges
- Prometheus scrape and alerting examples
- One structured event per agent lifecycle transition

### Plugin architecture

Every replaceable component has an interface, working default, and a configuration struct; the store also has a contract test, `storetest`, and the others are planned. Plugins export only ordinary Go configuration and constructors; the composition root owns YAML loading and plugin selection.

Additional implementations can also be built outside this repository. An external program may supply its own plugin table and reuse the same configuration loader.

See [Add a plugin](docs/plugins.md) for implementation, metrics, logging, testing, and documentation requirements.

## Run

### Docker

```bash
docker build -t dnsid-server:dev .
docker run --rm -p 8080:8080 dnsid-server:dev
curl -f http://127.0.0.1:8080/health
```

With no configuration file, the server runs the local development profile:

- Listen on `:8080`
- SQLite in memory
- Anonymous authentication
- Zone `test`
- Entity `registry.test`
- External URL `https://test`
- A process-local entity key

The generated local key is lost when the process exits.

### From source

```bash
make build
bin/dnsid-server serve
```

Use a persistent deployment configuration:

```bash
bin/dnsid-server serve --config /path/to/dnsid.yaml
```

The configuration can also be supplied through `DNSID_CONFIG`.

### Docker with persistent data

```bash
docker run --rm -p 8080:8080 \
  -v "$PWD/dnsid.yaml:/etc/dnsid/config.yaml:ro" \
  -e DNSID_CONFIG=/etc/dnsid/config.yaml \
  -v dnsid-data:/data \
  dnsid-server:dev
```

The image runs as user `10001`. `/data` must be writable by that user.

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

## Develop

```bash
make lint test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [the documentation index](docs/) for architecture, configuration, plugin, and conformance guidance.

## License

Open DNSid Server is licensed under the Apache License, Version 2.0. See [LICENSE.txt](LICENSE.txt), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
