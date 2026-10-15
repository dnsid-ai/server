# server

The HTTP surface of the Open DNSid Server. `New(deps, opts...)` returns one `http.Handler`: a host router in front of two standard `http.ServeMux`es, the API behind the auth middleware and the agent host's handlers. Nothing here holds domain logic.

The reference contract's routes are generated from [`api/openapi.yaml`](../api/README.md) into `openapi.gen.go`: the request and response types, the `ServerInterface`, and `HandlerWithOptions`, which registers every operation on the mux with standard `"METHOD /path"` patterns. The `server` struct implements `ServerInterface`; `New` hands it and the mux to `HandlerWithOptions`. The spec surface and the OIDC discovery document are hand-written and registered on the same mux beside them.

## Today

- `GET /health` and `GET /version`, open to everyone, served by `GetHealth` and `GetVersion` in `health.go`.
- The OIDC discovery document and issuer JWKS, hand-written in `oidc.go`.
- `POST /api/v1/agent` (`CreateAgent` in `agent.go`): registers a managed agent under `Deps.Zone` through `registry.Registry.Register`, which stores it PENDING, issues its challenge and moves it to PROVISIONING in one transaction. Answers 201 with the SDK's `AgentCreated` shape; `id` is the agent's FQDN, `status` is `VERIFICATION`, and `publication_config` carries the entity and the status URL (the key and log URLs wait for slices 3, 4 and 7). `managed: false` is refused 403 `self_managed_disabled`; the other codes are in the operation's description in the document.
- `GET /api/v1/agent/{fqdn}/status` (`GetAgentStatus` in `agent.go`): the SDK's `AgentDetail` from `registry.Registry.Lookup`. `challenge` and `challenge_expires_at` appear only while the agent is in PROVISIONING; `managed` is always `dnsid`, `environment` always `production`; an unknown name is 404 `agent_not_found`.
- `POST /api/v1/agent/{fqdn}/challenge` (`SubmitChallenge` in `agent.go`): the agent's answer, `{nonce, signature}` with the signature as unpadded base64url over the nonce's bytes, handed to `registry.Registry.AnswerChallenge`, which verifies it under the operational key, consumes the nonce and moves the agent PROVISIONING→VERIFYING→ACTIVE in one transaction. 202 with no body on success; `challenge_mismatch`, `challenge_expired` and `signature_invalid` are 400, an unknown agent 404, an agent not in PROVISIONING (a replay) 409 `agent_not_provisioning`.
- The operational key JWKS on each agent's own name, `GET /.well-known/jwks.json` with the agent's FQDN as `Host` (`handleOperationalKey` in `operationalkey.go`): the one current key, the JWK the agent registered served verbatim with `kid` set to its RFC 7638 thumbprint and `alg` to the algorithm of its type (`registry.PublishedKey`). Served for every stored agent, PROVISIONING included, since the record is published before the challenge is answered (ADR 0001). This is the `ku` surface of the spec; the path is this server's choice and reaches clients only through `ku_url` and, from step 4.2, the record. The create and status responses report `publication_config.ku_url` as `<scheme>://<fqdn>/.well-known/jwks.json`, the scheme being the base URL's, or `https` when none is configured.
- The transparency log's read surface under the log prefix's path (`/log` by default), hand-written in `log.go`: `checkpoint`, `dnsid-policy`, `tile/{L}/{N}` and `tile/entries/{N}`, with the partial-tile `.p/{W}` suffix, served from `Deps.Log` with the content types the C2SP tlog-tiles specification names. A resource the log does not have, or a tile name that cannot be one, is 404. This is spec surface, registered on the mux beside the generated routes, not part of the OpenAPI document (ADR 0002).
- `POST /api/v1/agent/{fqdn}/reject` (`RejectAgent` in `agent.go`, admin only): `registry.Registry.Reject` moves a PROVISIONING agent to REVOKED with the reason `policyViolation` and withdraws its challenge; the answer is the SDK's `LifecycleResponse` with `status` `REVOKED`, since the specification has no rejected state. 409 `agent_not_provisioning` in any other state, 404 for an unknown agent.
- `/api/v1/api-keys` (`CreateAPIKey`, `ListAPIKeys`, `RevokeAPIKey` in `apikey.go`): create answers 201 with the key shown this once; list is every key oldest first without the key; revoke is `DELETE /api/v1/api-keys/{id}`, 204, and the key is refused on the next request; a second revoke is 404 `api_key_not_found`. A role that is not `admin` or `member` is 400 `invalid_request`.
- The route table (`routeRoles` in `routes.go`) names the role each operation under `/api/v1` needs, keyed by its ServeMux pattern: key management and reject need `admin`, everything else `member`, which an admin also has. `requireRole` enforces it in one middleware inside `requireAuth`: it resolves the request's pattern on the mux without serving it and answers 403 `forbidden` when the principal's role does not allow the required one. A route mounted with `WithHandler` under `/api/v1` is not in the table and takes any principal. `TestRouteTable` fails when an operation of the document has no entry.
- Every other operation in the document answers 501 `not_implemented` from `unimplemented.go`. A slice that implements one deletes its stub there and adds the real method beside the code it calls.
- Everything at or under `/api/v1` needs a principal: the middleware asks `Deps.Authenticator` for one and answers 401 otherwise. The middleware wraps the whole mux rather than each route, so it covers routes however they are registered, by hand, through `WithHandler`, or generated from the OpenAPI document (ADR 0002).
- API keys (`apikey.go`): `APIKeys{Store}` is the `Authenticator` for `Authorization: Bearer <key>`. The key is hashed with SHA-256 and looked up in the store; the principal is the key's ID with the key's role. Nothing is cached, so a revoked key is refused on the next request. `Chain` tries several authenticators in order; `cmd/dnsid-server` puts `APIKeys` ahead of `Anonymous` when `--allow-insecure-anonymous` is on. `EnsureBootstrapKey(ctx, store, operatorKey)` gives the store its first admin key: the operator's when one is given (idempotent across restarts, refused below `MinAPIKeyLength`), otherwise a generated one when the store has no keys, returned once for the composition root to print.

### Why SHA-256 and not a password hash

A key is 32 random bytes from `GenerateAPIKey`, not something a person chose. With 256 bits of entropy there is nothing for a dictionary or a rainbow table to try, so a plain SHA-256 is as good as the key itself and costs nothing on a request, where bcrypt or argon2 would cost tens of milliseconds every call. The store keeps only the hash, so a leaked database reveals no key. The one key that may be weaker is the operator's `--bootstrap-admin-key`; `EnsureBootstrapKey` refuses one shorter than 16 characters, and the flag's help says to treat it like a password.
- A path, query or header parameter the generated wrapper cannot bind, such as a missing `Idempotency-Key` or a non-integer `limit`, is answered 400 `invalid_request` by `handleParamError` before any handler runs.

## Host routing

The outermost handler (`hostRouter` in `host.go`) reads the request's `Host`, strips the port, case-folds it and drops a trailing dot, then decides:

- The base URL's host (`Deps.BaseURL`) is the API, with no lookup.
- Any other name is looked up in the registry (`registry.Registry.Lookup` through the `agentLookup` interface). A registered agent's name goes to the agent mux with the agent in the request's context (`agentFrom`); the agent mux serves only the documents the agent's record points at on its own host, so any other path there, including `/health` and `/api/v1`, is 404.
- A name the registry does not know, an IP literal, or an empty `Host` is the API. An operator may front the server with any name, so an unknown host is not an error.
- A lookup that fails for a reason other than "not found" is 500 with a plain-text body.

What the agent host serves today: `GET /.well-known/jwks.json`, the operational key. Nothing on the agent host is behind the auth middleware; it is spec surface for relying parties. Step 4.1 adds the entity's host beside it: compare the name against `Deps.Entity` before the registry lookup and hand it a third mux, or, when the entity is the zone itself, the same check in front of the API. Step 4.5's status document is on the base URL, so it is a hand-registered route on the API mux, not here.

## Adding an operation

1. Add the route and its schemas to `api/openapi.yaml`.
2. `make generate`.
3. Implement the new `ServerInterface` method on `server`, reading the principal with `PrincipalFrom(r.Context())` and writing errors with `writeError`. Delete the stub from `unimplemented.go`.
4. Name the role the operation needs in `routeRoles` (`routes.go`) and add its request line to `apiRoutes` in `routes_test.go`.
5. Add what the handler needs to `Deps`.

## Touchpoints

- **Imports**: `registry` (the `Registry`, `Store`, `PublishedKey` and the errors the handlers map onto codes), `tlog` (for `ErrNotFound` and the tile path parsers), `buildinfo` and `github.com/oapi-codegen/runtime` (parameter binding in the generated wrapper). Later: `dnsid-go`. A test imports dnsid-go to check the wire constants (`publishProfile`, `READY`) against the SDK.
- **Imported by**: `cmd/dnsid-server`, and any program that embeds the server.
- **`Deps`**: the concrete values the handlers call. `Authenticator` (nil means nobody is authenticated), `Store` (nil means a fresh `registry.MemoryStore`), `Zone` (the managed zone; empty means registration answers 503 `zone_not_configured`), `Entity` (the `gi` of every agent; empty means the zone), `BaseURL` and `IssuerKey` for the OIDC issuer, `Log` (nil means no log routes) and `LogPrefix` (the URL the log is published at; its path is the mount point, empty means `/log`). `New` builds one `registry.Registry` over the store and zone. Later slices add the DNS provider.
- **`agentLookup`**: `Lookup(ctx, fqdn) (*registry.Agent, *registry.Challenge, error)`, what the host router needs to tell an agent's name from any other host; `*registry.Registry` satisfies it. Unexported: `New` always wires the registry it built, and a test substitutes a map.
- **`Log`**: `Checkpoint(ctx)`, `Tile(ctx, level, index, width)`, `EntriesTile(ctx, index, width)`, `Policy()`, the read methods the log handlers call, defined here because this package is their only consumer. `*tlog.Log` implements it; a read that finds nothing returns an error wrapping `tlog.ErrNotFound`.
- **Status names**: `statusName` maps the specification state onto the SDK's `status` (ACTIVE is `READY`, PROVISIONING is `VERIFICATION`, the rest are their own names); `protocolStatus` carries the specification state.
- **`Authenticator`**: `Authenticate(*http.Request) (*Principal, error)`, defined here because this package is its only consumer. A nil principal with a nil error is "no credentials" (401); an error is the authenticator's own failure (500). `APIKeys{Store}` authenticates bearer keys against `registry.Store`; `Anonymous{}` makes every request an admin, which `--allow-insecure-anonymous` adds behind the keys through `Chain`. Handlers read the principal with `PrincipalFrom(ctx)`.
- **API keys**: `GenerateAPIKey`, `HashAPIKey`, `EnsureBootstrapKey`, `MinAPIKeyLength`, `BootstrapKeyName`. The stored record is `registry.APIKey`; its `Role` is the string of a `Role` here.
- **`Principal`** and **`Role`**: `Principal{Name, Role}`; roles are `RoleAdmin` and `RoleMember`, `Role.Valid` picks them out and `Role.Allows(required)` is the one rule: admin allows everything, member allows member. `routeRoles` names the role per operation.
- **Errors**: one JSON shape for every error, the document's `ErrorResponse`: `{"error": "<stable code>", "message": "..."}`, the two keys the dnsid-go client decodes. `writeError` writes it; codes are constants in `api.go`.
- **Generated**: `openapi.gen.go`, by `make generate`; `oapi-codegen.yaml` configures the generator. CI fails when the file is stale.
- **Options**: `WithHandler(pattern, handler)` mounts an extra handler on the same mux.
- **Flags and environment**: none; `cmd/dnsid-server` reads them and fills `Deps`.

## Tests

```
go test -race ./server/
```

`server_test.go` covers health, version, `WithHandler`, every generated route's 501 stub, that the generated routes are guarded, and the 400 for an unbindable parameter; `host_test.go` drives the host router with a fake lookup and checks through `New` that a registered name reaches the agent mux and any other host the API; `operationalkey_test.go` reads the JWKS on an agent's name for both key types and pins where `ku_url` points; `auth_test.go` drives the middleware with a stub handler and checks through `New` that `/api/v1` is guarded and nothing else is; `apikey_test.go` covers key generation and hashing, the `APIKeys` authenticator (including a revoked key), `Chain`, the bootstrap key, that a request with the bootstrap key reaches a handler as an admin, and the three key-management operations end to end; `routes_test.go` checks the route table against every operation of the document and drives `requireRole` through `New` for a member, an admin and an unknown role; `agent_test.go` covers the agent routes, reject among them; `oidc_test.go` covers the issuer surface; `log_test.go` drives the log routes against a fake `Log` and checks the mount point follows `LogPrefix`.
