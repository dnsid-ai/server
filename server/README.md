# server

The HTTP surface of the Open DNSid Server. `New(deps, opts...)` returns one `http.Handler`: a standard `http.ServeMux` behind the auth middleware. Nothing here holds domain logic.

The reference contract's routes are generated from [`api/openapi.yaml`](../api/README.md) into `openapi.gen.go`: the request and response types, the `ServerInterface`, and `HandlerWithOptions`, which registers every operation on the mux with standard `"METHOD /path"` patterns. The `server` struct implements `ServerInterface`; `New` hands it and the mux to `HandlerWithOptions`. The spec surface and the OIDC discovery document are hand-written and registered on the same mux beside them.

## Today

- `GET /health` and `GET /version`, open to everyone, served by `GetHealth` and `GetVersion` in `health.go`.
- The OIDC discovery document and issuer JWKS, hand-written in `oidc.go`.
- Every other operation in the document answers 501 `not_implemented` from `unimplemented.go`. A slice that implements one deletes its stub there and adds the real method beside the code it calls.
- Everything at or under `/api/v1` needs a principal: the middleware asks `Deps.Authenticator` for one and answers 401 otherwise. The middleware wraps the whole mux rather than each route, so it covers routes however they are registered, by hand, through `WithHandler`, or generated from the OpenAPI document (ADR 0002).
- A path, query or header parameter the generated wrapper cannot bind, such as a missing `Idempotency-Key` or a non-integer `limit`, is answered 400 `invalid_request` by `handleParamError` before any handler runs.

## Adding an operation

1. Add the route and its schemas to `api/openapi.yaml`.
2. `make generate`.
3. Implement the new `ServerInterface` method on `server`, reading the principal with `PrincipalFrom(r.Context())` and writing errors with `writeError`. Delete the stub from `unimplemented.go`.
4. Add what the handler needs to `Deps`.

## Touchpoints

- **Imports**: `buildinfo` and `github.com/oapi-codegen/runtime` (parameter binding in the generated wrapper). Later: `registry`, `tlog`, `dnsid-go`.
- **Imported by**: `cmd/dnsid-server`, and any program that embeds the server.
- **`Deps`**: the concrete values the handlers call. `Authenticator` (nil means nobody is authenticated). Later slices add the store, zone, entity, DNS provider and log.
- **`Authenticator`**: `Authenticate(*http.Request) (*Principal, error)`, defined here because this package is its only consumer. A nil principal with a nil error is "no credentials" (401); an error is the authenticator's own failure (500). `Anonymous{}` makes every request an admin; `--allow-insecure-anonymous` installs it. Handlers read the principal with `PrincipalFrom(ctx)`.
- **`Principal`** and **`Role`**: `Principal{Name, Role}`; roles are `RoleAdmin` and `RoleMember`. Slice 6 adds the route table that names the role each route needs.
- **Errors**: one JSON shape for every error, the document's `ErrorResponse`: `{"error": "<stable code>", "message": "..."}`, the two keys the dnsid-go client decodes. `writeError` writes it; codes are constants in `api.go`.
- **Generated**: `openapi.gen.go`, by `make generate`; `oapi-codegen.yaml` configures the generator. CI fails when the file is stale.
- **Options**: `WithHandler(pattern, handler)` mounts an extra handler on the same mux.
- **Flags and environment**: none; `cmd/dnsid-server` reads them and fills `Deps`.

## Tests

```
go test -race ./server/
```

`server_test.go` covers health, version, `WithHandler`, every generated route's 501 stub, that the generated routes are guarded, and the 400 for an unbindable parameter; `auth_test.go` drives the middleware with a stub handler and checks through `New` that `/api/v1` is guarded and nothing else is; `oidc_test.go` covers the issuer surface.
