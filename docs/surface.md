# Surface

What this server exposes, where each piece is defined, and whether a second implementation must match it. Suite names refer to [conformance.md](conformance.md).

## Spec-mandated

The draft defines these by semantics and required properties, and names them only by URL inside the `_dnsid` TXT record. Paths below are this server's choice; a second implementation may use any path as long as the record points at it.

| Surface | Draft requires | This server | Suite |
|---|---|---|---|
| `_dnsid` TXT record | tags `v`, `gi`, `ek`, `ku`, `lr`, `su`, `sg`; canonical form and signature per dnsid-go | built and signed by the `registry` package, published through `DNSProvider` | `spec` |
| Operational key (`ku`) | JWKS on the agent's own host, exactly one current key, `kid` and `alg`, HTTPS | served on the agent's FQDN by host routing | `spec` |
| Entity key (`ek`) | JWKS on the `gi` host or under it | served on the configured entity's host, the managed zone by default | `spec` |
| Status service (`su`) | current state, last transition timestamp, reason code when REVOKED, HTTPS | JSON document per agent | `spec` |
| Log (`lr`) | C2SP tiled log: `checkpoint`, `tile/{L}/{N}`, `tile/entries/{N}`, optional `dnsid-policy`; Ed25519 checkpoint signature | tessera on posix storage under the data directory | `spec` |
| States and events | PENDING, PROVISIONING, VERIFYING, ACTIVE, RETIRED, REVOKED; ISSUANCE, KEY_ROTATION, REVOCATION, RETIREMENT, MIGRATION | `registry` state machine | `spec` |

## Reference contract

This server's own API. The wire shapes and the `/api/v1` prefix follow the dnsid-go client today; they may change, or become configurable, in a coordinated SDK release. The routes under `/api/v1` and the health and version routes are described by `api/openapi.yaml`, from which the types, the handler interface and the routing are generated (ADR 0002). The OIDC issuer's routes are defined by OpenID Connect Discovery and served at the configured issuer URL; they are not in the document.

| Surface | Suite | Notes |
|---|---|---|
| `POST /api/v1/agent`, `GET .../status`, `POST .../challenge` | `core` | Registration issues a challenge and publishes in PROVISIONING; answering it makes the agent ACTIVE (ADR 0001). `status` keeps the SDK names, `protocolStatus` carries the spec state. The status route reports `challenge` and `challenge_expires_at` only while the agent is PROVISIONING, with `created_at` from registration and `updated_at` from the last transition. It answers 404 `not_found` for a name it does not hold, including one that is not a DNS name. The challenge route takes the nonce and a base64url Ed25519 signature over its bytes by the operational key and answers 202 with no body; the challenge can be answered for 48 hours. The accepted answer sent again is 202 again, so a client that lost the first can retry. It refuses with the hosted registry's codes: 404 `not_found`, 409 `agent_not_in_verification` for any other answer to an agent that is not PROVISIONING, and 400 `challenge_not_found` for a nonce that is not the agent's, `challenge_expired`, or `signature_verification_failed` for a signature the operational key did not make. Registration takes no `Idempotency-Key`: the domain and the public key already identify the agent, and a retry of a taken name answers `agent_exists`. A `capabilities_url` is checked for the form the record's `cu` tag can carry, never fetched. |
| `POST .../record`, `POST .../signature` | `core` | Canonical record and entity signature on demand. |
| `GET .../events`, `POST .../revoke`, `POST .../cancel`, `GET /api/v1/agent` | `core` | |
| `POST .../retire`, key rotation | `lifecycle` | |
| `/api/v1/api-keys`, roles admin and member, `POST .../reject` | `auth` | No organisations: keys belong to the one tenant. |
| OIDC discovery, issuer JWKS, token endpoint | `oidc` | Issuer URL from configuration. |
| `POST .../tlog/issuance/prepare`, `.../tlog/key-rotation/prepare`, `.../tlog/events` | `tlog-write` | Entries are signed by the agent. |
| Self-managed registration | `self-managed` | Off by default; refused with `self_managed_disabled`. |
| `GET /health`, `GET /version` | `core` | |

## Replaceable parts

Each replaceable part is an interface defined in the package that consumes it, with a working default, so the server runs with nothing else configured. A plugin is one implementation of it, selected by `name` in the configuration file (ADR 0003). A program that imports the module supplies its own implementation through `server.New` or the `registry` constructors; nothing in the protocol core changes.

| Replaceable part | Consumed by | Default plugin | Also here |
|---|---|---|---|
| `Store` | `registry` | SQLite at `:memory:` | SQLite on a file under `/data` |
| `DNSProvider` | `registry` | memory | CoreDNS zone files, Route 53, Name.com |
| `Authenticator` | `server` | none: every `/api/v1` request is refused; the local profile selects anonymous | API keys |
| `Signer` for the entity key and the log key | `registry`, `tlog` | Ed25519 keys as files in the data directory | |
| Log storage | `tlog` | tessera posix driver under the data directory | |
| `Observer` of lifecycle events | `registry` | no-op; the event store records every transition regardless | |
| Routes | `server` | the surfaces above | an option on `server.New` mounts extra handlers on the same mux |

The workflow executor is a concrete type that orders the steps around a transition. It becomes an interface when a second executor exists, not before.
