# Surface

What this server exposes, where each piece is defined, and whether a second implementation must match it. Suite names refer to [conformance.md](conformance.md).

## Spec-mandated

The draft defines these by semantics and required properties, and names them only by URL inside the `_dnsid` TXT record. Paths below are this server's choice; a second implementation may use any path as long as the record points at it.

| Surface | Draft requires | This server | Suite |
|---|---|---|---|
| `_dnsid` TXT record | tags `v`, `gi`, `ek`, `ku`, `lr`, `su`, `sg`; canonical form and signature per dnsid-go | built and signed by the `registry` package, published through `DNSProvider` into the agent's zone, the first zone the provider holds above the agent's name, when the agent enters PROVISIONING, republished on every transition and withdrawn on RETIRED or REVOKED, each inside the transition's store transaction; the agent's address record, an `A`, `AAAA` or `CNAME` to the host of `external_url`, goes beside it | `spec` |
| Operational key (`ku`) | JWKS on the agent's own host, exactly one current key, `kid` and `alg`, HTTPS | served on the agent's FQDN by host routing, at the path `publication_config.ku_url` reports, cacheable for five minutes; a key registered without a `kid` gets its RFC 7638 thumbprint and one without an `alg` gets `EdDSA`, so the record and the log entries name the same `kid` as the document | `spec` |
| Entity key (`ek`) | JWKS on the `gi` host or under it | one Ed25519 key for the whole registry, served at the path `publication_config.ek_url` reports on every host that reaches the API, the configured entity's among them; exactly one key, its RFC 7638 thumbprint as `kid`, `alg` `EdDSA`, cacheable for five minutes | `spec` |
| Status service (`su`) | current state, last transition timestamp, reason code when REVOKED, HTTPS | one JSON document per agent, served at the path `publication_config.status_url` reports on every host that reaches the API, read without a credential: `state` is the spec state, `lastTransitionAt` when it was last set, `revocationReason` present only once the agent is REVOKED; uncacheable while the agent is in motion and cacheable for five minutes once it is settled | `spec` |
| Log (`lr`) | C2SP tiled log: `checkpoint`, `tile/{L}/{N}`, `tile/entries/{N}`, optional `dnsid-policy`; Ed25519 checkpoint signature | tessera on posix storage under the data directory, one log per server, its origin the host and path of `external_url` plus `/tlog` and its scope the `tlog` block's `scope`; the checkpoint is signed by the log key and cosigned by the log's own witness key with the time of the read, which is the accepted timestamp dnsid-go's default freshness rule requires; the `components/tlog/tessera` package holds the log and `server` serves its read surface under `/tlog` on every host that reaches the API: `checkpoint` as text, never cached; `tile/{L}/{N}` and `tile/entries/{N}`, with `.p/{W}` for a partial tile, as octet streams cacheable for a year and immutable, since a tile at a given width never changes; `dnsid-policy` as text, cacheable for five minutes; a tile the log does not have, or a path that is not a tile's, is 404 in the error shape, and a server with no log answers 503 `tlog_unavailable` | `spec` |
| States and events | PENDING, PROVISIONING, VERIFYING, ACTIVE, RETIRED, REVOKED; ISSUANCE, KEY_ROTATION, REVOCATION, RETIREMENT, MIGRATION | `registry` state machine | `spec` |

## Reference contract

This server's own API. The wire shapes and the `/api/v1` prefix follow the dnsid-go client today; they may change, or become configurable, in a coordinated SDK release. The routes under `/api/v1` and the health and version routes are described by `api/openapi.yaml`, from which the types, the handler interface and the routing are generated (ADR 0002). The document's tags group the routes; the `self-managed` tag marks the two of the record-signing handshake, which a client of a managed agent can ignore. The OIDC issuer's routes are defined by OpenID Connect Discovery and served at the configured issuer URL; they are not in the document.

| Surface | Suite | Notes |
|---|---|---|
| `POST /api/v1/agent`, `GET .../status` | `core` | Registration publishes in PROVISIONING, inside the store transaction, so a registration whose records cannot be published did not happen; the agent-countersigned ISSUANCE entry (the `tlog-write` suite) proves it holds its operational key and makes it ACTIVE (ADR 0001). `status` keeps the SDK names, `protocolStatus` carries the spec state, and `dns_published` follows from the state: true in PROVISIONING and ACTIVE, false otherwise, with no `dns_published_at`. The status route reports `created_at` from registration and `updated_at` from the last transition, and answers 404 `not_found` for a name it does not hold, including one that is not a DNS name. Registration takes no `Idempotency-Key`: the domain and the public key already identify the agent, and a retry of a taken name answers `agent_exists`. A `capabilities_url` is checked for the form the record's `cu` tag can carry, never fetched. A `domain` that is itself a zone the provider holds registers at the zone apex, with the TXT record at `_dnsid.<zone>` and the address record at the zone's own name, when the external URL's host is an IP literal; a name there refuses it with `apex_needs_address`, since a `CNAME` cannot sit beside the SOA and NS. The entity and the host of the external URL are never agents and answer `domain_reserved`, since the server routes their documents by host. |
| `POST .../record`, `POST .../signature` | `core` | For a managed agent the registry holds the entity key, so both routes answer from the record it builds: the record route answers 200 with the canonical content, the entity key's `kid` as `signingKid` and the tags, and refuses a body naming another `kid` with 422 `signing_kid_mismatch` (422 `signing_kid_empty` for none); the signature route ignores the body's `signature`, republishes the agent's records through `DNSProvider` and answers 202 with them as published: the TXT record at `_dnsid.<fqdn>.` with its TTL and signed value, and the address record at `<fqdn>.`, the same on every call. Neither stores anything: the record is a function of the agent and the configuration. No `expiresAt`, since the records do not expire. Both answer 404 `not_found` for a name the registry does not hold and 409 `wrong_state` for a RETIRED or REVOKED agent. |
| `GET .../events`, `POST .../revoke`, `POST .../cancel`, `GET /api/v1/agent` | `core` | |
| `POST .../retire`, key rotation | `lifecycle` | |
| `/api/v1/api-keys`, roles admin and member, `POST .../reject` | `auth` | No organisations: keys belong to the one tenant. |
| OIDC discovery, issuer JWKS, token endpoint | `oidc` | Issuer URL from configuration. |
| `POST .../tlog/issuance/prepare`, `.../tlog/key-rotation/prepare`, `.../tlog/events` | `tlog-write` | Entries are signed by the agent. |
| Self-managed registration | `self-managed` | Off by default; refused with `self_managed_disabled`. |
| `GET /health`, `GET /version` | `core` | |

## Replaceable parts

Each replaceable part is an interface defined in the package that consumes it, with a working default, so the server runs with nothing else configured. A plugin is one implementation of it, selected by `name` in the configuration file (ADR 0003). A program that imports the module supplies its own implementation through `server.New` or the `registry` constructors; nothing in the protocol core changes. The log is a part so that a log run elsewhere, such as one shared by many registries, can attach through `registry.TransparencyLog` and put its own prefix in every record's `lr`. The plugin for that, and the submission API that a shared log needs, wait for a design.

| Replaceable part | Consumed by | Default plugin | Also here |
|---|---|---|---|
| `Store` | `registry` | SQLite at `:memory:` | SQLite on a file under `/data` |
| `DNSProvider` | `registry` | memory: holds the configured zone and any the `dns` block lists, where nothing resolves them | `zonefile`: a zone file per zone for CoreDNS, BIND, NSD or Knot to serve, meant for local testing; Route 53, Name.com |
| `Authenticator` | `server` | none: every `/api/v1` request is refused; the local profile selects anonymous | API keys |
| `EntitySigner` for the entity key | `registry` | `file`: an Ed25519 private JWK in a file under the data directory, generated on first start | `memory`: a fresh key per start, the local profile's |
| `TransparencyLog` | `registry` | `tessera`: tessera's posix driver on a directory under the data directory, the log key and the witness key as note signing key files beside it, generated on first start and named for the origin, and the witness the log's own cosignature until an operator configures independent witnesses; the local profile runs it on a temporary directory | |
| `Observer` of lifecycle events | `registry` | no-op; the event store records every transition regardless | |
| Routes | `server` | the surfaces above | an option on `server.New` mounts extra handlers on the same mux |

The workflow executor is a concrete type that orders the steps around a transition. It becomes an interface when a second executor exists, not before.
