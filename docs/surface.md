# Surface

What this server exposes, where each piece is defined, and whether a second implementation must match it. Suite names refer to [conformance.md](conformance.md).

## Spec-mandated

The draft defines these by semantics and required properties, and names them only by URL inside the `_dnsid` TXT record. Paths below are this server's choice; a second implementation may use any path as long as the record points at it.

| Surface | Draft requires | This server | Suite |
|---|---|---|---|
| `_dnsid` TXT record | tags `v`, `gi`, `ek`, `ku`, `lr`, `su`, `sg`; canonical form and signature per dnsid-go | built and signed by the `registry` package, published through `DNSProvider` | `spec` |
| Operational key (`ku`) | JWKS on the agent's own host, exactly one current key, `kid` and `alg`, HTTPS | served on the agent's FQDN by host routing, at `/.well-known/jwks.json`; the current key as registered or rotated to, `kid` the RFC 7638 thumbprint, former keys never served; TLS is the ingress's job | `spec` |
| Entity key (`ek`) | JWKS on the `gi` host or under it | served on the configured entity's host, the managed zone by default, at `/.well-known/dnsid-ek.json`; one Ed25519 key, `kid` the RFC 7638 thumbprint, generated on first start into the data directory | `spec` |
| Status service (`su`) | current state, last transition timestamp, reason code when REVOKED, HTTPS | JSON document per agent at `<base URL>/status/<fqdn>`: `{"state", "lastTransitionAt", "revocationReason"}`, the shape dnsid-go reads, served `Cache-Control: no-store` | `spec` |
| Log (`lr`) | C2SP tiled log: `checkpoint`, `tile/{L}/{N}`, `tile/entries/{N}`, optional `dnsid-policy`; Ed25519 checkpoint signature; each agent's stream begins with its bilateral ISSUANCE | tessera on posix storage under the data directory; `lr` names the agent's stream in it, whose entries the registry builds and verifies with dnsid-go's `c2sptlog` and appends as the stream's only writer | `spec` |
| States and events | PENDING, PROVISIONING, VERIFYING, ACTIVE, RETIRED, REVOKED; ISSUANCE, KEY_ROTATION, REVOCATION, RETIREMENT, MIGRATION | `registry` state machine | `spec` |

## Reference contract

This server's own API, described by `api/openapi.yaml`, from which the `server` routes and types and the `client` package are generated (ADR 0002). The wire shapes and the `/api/v1` prefix follow the dnsid-go client today; they may change, or become configurable, in a coordinated SDK release. Every error is `{"error": "<stable code>", "message": "..."}`. Every operation the document describes is implemented; a step that adds one to the document before its handler lands answers it 501 with the code `not_implemented` until then.

| Surface | Suite | Notes |
|---|---|---|
| `POST /api/v1/agent`, `GET .../status`, `POST .../challenge` | `core` | Registration issues a challenge and publishes in PROVISIONING; answering it makes the agent ACTIVE (ADR 0001). `status` keeps the SDK names, `protocolStatus` carries the spec state. `publication_config.ku_url` is the operational key's URL on the agent's own name. |
| `POST .../record`, `POST .../signature` | `core` | Canonical record and entity signature on demand. |
| `GET .../events`, `POST .../revoke`, `POST .../cancel`, `GET /api/v1/agent` | `core` | |
| `POST .../retire`, key rotation | `lifecycle` | A rotation is a prepared KEY_ROTATION entry (`POST .../tlog/key-rotation/prepare`, naming the current key by thumbprint and carrying the new one) that the agent signs with both keys and submits through `POST .../tlog/events`; the new key is then the one current key in the JWKS, the old one is kept as history on the agent, the record is republished and a `KEY_ROTATION` event recorded. |
| `/api/v1/api-keys`, roles admin and member, `POST .../reject` | `auth` | No organisations: keys belong to the one tenant. |
| OIDC discovery, issuer JWKS, token endpoint | `oidc` | Issuer URL from configuration. |
| `POST .../tlog/issuance/prepare`, `.../tlog/key-rotation/prepare`, `.../tlog/events` | `tlog-write` | The registry prepares the `dnsid.lifecycle` entry (dnsid-go's `c2sptlog` envelope) with its own signature where the profile wants one, the agent signs it and submits the exact bytes, and the registry verifies and appends them. Activation does not wait for the ISSUANCE: the agent is ACTIVE on its challenge and logs the ISSUANCE after, as dnsid-go's client does; the same bytes resubmitted are accepted at the same index. |
| Self-managed registration | `self-managed` | Off by default, refused with `self_managed_disabled`; `--allow-self-managed` accepts an agent on its own name outside the zone, whose operational key the registry fetches from the agent's host over HTTPS and compares with the registered one before the challenge activates it. The registry neither serves nor publishes anything for such an agent: `managed: self`, `dns_published` false. |
| `GET /health`, `GET /version` | `core` | |

## Replaceable parts

Each seam is an interface defined in the package that consumes it, with a working default, so the server runs with nothing else configured. A program that imports the module supplies its own implementation through `server.New` or the `registry` constructors; nothing in the protocol core changes.

| Seam | Consumed by | Default here | Also here |
|---|---|---|---|
| `Store` | `registry` | memory | SQLite |
| `DNSProvider` | `registry` | memory | CoreDNS zone files, Route 53, Name.com |
| `Authenticator` | `server` | anonymous (flagged) | API keys |
| `Signer` for the entity key and the log key | `registry`, `tlog` | Ed25519 keys as files in the data directory | |
| Log storage | `tlog` | tessera posix driver under the data directory | |
| `KeyFetcher` for a self-managed agent's key | `registry` | `HTTPSKeyFetcher`, in-process HTTPS on the system roots, plus the CAs in `--agent-ca-file` | |
| `Observer` of lifecycle events | `registry` | `RecordPublisher`, which publishes, republishes and withdraws the record through `DNSProvider` after each transition commits; then `server`'s log recorder, which appends the entity-signed REVOCATION or RETIREMENT entry to the agent's stream when the stream has its ISSUANCE; the event store records every transition regardless | an extra observer through `server.Deps.Observer` |
| Routes | `server` | the surfaces above | an option on `server.New` mounts extra handlers on the same mux |

The workflow executor is a concrete type that orders the steps around a transition. It becomes an interface when a second executor exists, not before.
