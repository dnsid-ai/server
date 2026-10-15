# api

`openapi.yaml` is the reference contract: the HTTP API this server defines beyond the DNSid specification (ADR 0002). It is the source of truth; the Go code is generated from it. There is no Go package here.

## What is in it

- The routes in the reference-contract table of [docs/surface.md](../docs/surface.md): registration, status, challenge, record, signature, events, revoke, cancel, retire, reject, API keys, the transparency-log prepare and submit routes, the OIDC token endpoint, and `/health` and `/version`.
- One error shape, `ErrorResponse`: `{"error": "<stable code>", "message": "..."}`, the two keys dnsid-go's `RegistryAPIError` decodes.
- Wire shapes seeded from what dnsid-go's registry client sends and expects. Nothing in the document is a field dnsid-go does not use, except the API-key operations, which dnsid-go does not have.

## What is not

- The spec surface: operational key, entity key and status documents and the log tiles. The draft fixes their semantics, not their paths or schemas, so they stay hand-written in `server`.
- OIDC discovery and the issuer JWKS, fixed by OpenID Connect rather than by this server.

The API-key operations (`/api/v1/api-keys`) are this server's own: dnsid-go has no client for them, so their shapes were defined here in slice 6 and kept small.

## Changing the contract

1. Edit `openapi.yaml`. A new route gets an `operationId` (camelCase; the generator turns it into the Go method name), a tag naming its conformance suite, the error responses it can answer, and `security: []` only when it is open to everyone.
2. `make generate`. It regenerates `server/openapi.gen.go` (types, `ServerInterface`, `ServeMux` registration) and `client/openapi.gen.go` (types and client) with the `oapi-codegen` pinned as a tool in `go.mod`.
3. Implement the new `ServerInterface` method on the `server` struct (a 501 `not_implemented` stub in the error shape while the handler is pending).
4. Commit the generated files. CI runs `make generate` and fails when they differ.

A breaking change to the contract is a minor version bump of the module, with no shim (pre-1.0 rule). Bump `info.version` in the document with it.

## Generator settings

`server/oapi-codegen.yaml` and `client/oapi-codegen.yaml`: standard-library `net/http` mode only, `ToCamelCaseWithInitialisms` naming with `FQDN`, `JWK` and `OIDC` added, and optional fields as plain values with `omitzero` rather than pointers. A field that must stay a pointer because its zero value is meaningful (a log index of 0, a tri-state boolean) says so with `x-go-type-skip-optional-pointer: false`.
