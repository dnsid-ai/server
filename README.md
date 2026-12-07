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

## Example

The DNSid SDKs work with this server through their `/v2` registry clients. This example uses [dnsid-go](https://github.com/dnsid-ai/dnsid-go) to take an agent through its lifecycle: create its identity, verify it, revoke it, and see verification fail.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func main() {
	ctx := context.Background()
	const fqdn = "my-agent.agents.test"

	// The registry's /v2 API.
	registry, err := dnsid.NewRegistryClientWithOptions("http://localhost:8080",
		dnsid.WithRegistryAPI(dnsid.RegistryAPIV2),
		dnsid.WithAuthToken(""), // your API token; a registry on loopback needs none
	)
	if err != nil {
		log.Fatal(err)
	}

	// The agent's Ed25519 key, created on the first run and kept in my-agent.jwk.
	keys, err := dnsid.LoadOrCreateLocalKeyProvider("my-agent.jwk", dnsid.JoseAlgEdDSA)
	if err != nil {
		log.Fatal(err)
	}

	// 1. Create the identity.
	// Register the agent's name and public key; the agent starts PROVISIONING.
	created, err := registry.CreateAgent(ctx, &dnsid.CreateAgentRequest{Domain: fqdn, PublicKey: keys.JWK()})
	if err != nil {
		log.Fatal(err)
	}

	// The registry prepares the ISSUANCE log entry, signed with its entity key.
	prepared, err := registry.PrepareIssuance(ctx, fqdn, "")
	if err != nil {
		log.Fatal(err)
	}

	// Countersign the entry with the agent's key: open the agent's stream in the
	// log, parse the entry, add the agent's signature and serialize it again.
	tlog, err := c2sptlog.New(created.PublicationConfig.LogRef)
	if err != nil {
		log.Fatal(err)
	}
	event, err := tlog.ParsePreparedEvent(prepared.EntryBytes)
	if err != nil {
		log.Fatal(err)
	}
	event, err = tlog.SignPreparedEvent(ctx, event, c2sptlog.SignerOperationalCountersignature, keys)
	if err != nil {
		log.Fatal(err)
	}
	entry, err := tlog.PreparedEntryBytes(ctx, event)
	if err != nil {
		log.Fatal(err)
	}

	// Submit the countersigned entry. Once it is in the log the agent is ACTIVE,
	// and the registry publishes its _dnsid record.
	_, err = registry.SubmitPreparedEvent(ctx, fqdn, entry, "", nil)
	if err != nil {
		log.Fatal(err)
	}
	_, err = registry.WaitForStatus(ctx, fqdn, []string{"ACTIVE"}, nil)
	if err != nil {
		log.Fatal(err)
	}

	// 2. Verify: resolve _dnsid and check the record, its keys, its status and the log.
	// The record reaches DNS shortly after activation, so retry while it does.
	verifier, err := config.IdentityManagerFromEnvironment(ctx, nil, dnsid.Config{}, config.Dependencies{})
	if err != nil {
		log.Fatal(err)
	}
	verified, err := verifier.VerifyDomain(ctx, fqdn)
	for i := 0; err != nil && i < 10; i++ {
		time.Sleep(time.Second)
		verified, err = verifier.RefreshDomain(ctx, fqdn, dnsid.VerifyDomainOpts{})
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("verified:", verified.Status().State)

	// 3. Revoke.
	_, err = registry.RevokeAgent(ctx, fqdn, &dnsid.RevokeAgentRequest{AgentID: created.ID, Reason: dnsid.RegistryRevocationReasonOwnerRequest})
	if err != nil {
		log.Fatal(err)
	}

	// 4. Verify again, bypassing the cache: the agent is revoked, so this fails.
	_, err = verifier.RefreshDomain(ctx, fqdn, dnsid.VerifyDomainOpts{})
	fmt.Println("refused:", err)
}
```

Verification follows the HTTPS URLs in the agent's `_dnsid` record, and the container does not terminate TLS. Run the server behind a reverse proxy such as Caddy, with `external_url` set to a name the proxy serves rather than an IP address:

```
registry.test, *.agents.test {
    tls internal
    reverse_proxy dnsid-server:8080
}
```

Then point the verifier at the resolver that serves the zones and at the proxy's certificate authority:

```bash
DNSID_DNS_SERVER=127.0.0.1:15353 \
DNSID_CA_BUNDLE=caddy-root.crt \
DNSID_PRIVATE_HOSTS=.test \
DNSID_LOG_POLICY_URL=https://registry.test/tlog/dnsid-policy \
go run .
```

`DNSID_LOG_POLICY_URL` takes the log's policy from the registry itself, which suits local testing; a production verifier uses a trust profile it obtained independently (`DNSID_LOG_TRUST_PROFILE_FILE`).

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
