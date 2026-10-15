# server

The HTTP surface of the Open DNSid Server. `New(deps, opts...)` returns one `http.Handler`: a standard `http.ServeMux` behind the auth middleware. Nothing here holds domain logic.

## Today

- `GET /health` and `GET /version`, open to everyone.
- Everything at or under `/api/v1` needs a principal: the middleware asks `Deps.Authenticator` for one and answers 401 otherwise. The middleware wraps the whole mux rather than each route, so it covers routes however they are registered, by hand, through `WithHandler`, or generated from the OpenAPI document (ADR 0002).

## Touchpoints

- **Imports**: `buildinfo`. Later: `registry`, `tlog`, `dnsid-go`.
- **Imported by**: `cmd/dnsid-server`, and any program that embeds the server.
- **`Deps`**: the concrete values the handlers call. `Authenticator` (nil means nobody is authenticated). Later slices add the store, zone, entity, DNS provider and log.
- **`Authenticator`**: `Authenticate(*http.Request) (*Principal, error)`, defined here because this package is its only consumer. A nil principal with a nil error is "no credentials" (401); an error is the authenticator's own failure (500). `Anonymous{}` makes every request an admin; `--allow-insecure-anonymous` installs it. Handlers read the principal with `PrincipalFrom(ctx)`.
- **`Principal`** and **`Role`**: `Principal{Name, Role}`; roles are `RoleAdmin` and `RoleMember`. Slice 6 adds the route table that names the role each route needs.
- **Errors**: one JSON shape for every error, `{"error": "<stable code>", "message": "..."}`, the two keys the dnsid-go client decodes. Codes are constants in `api.go`.
- **Options**: `WithHandler(pattern, handler)` mounts an extra handler on the same mux.
- **Flags and environment**: none; `cmd/dnsid-server` reads them and fills `Deps`.

## Tests

```
go test -race ./server/
```

`server_test.go` covers health, version and `WithHandler`; `auth_test.go` drives the middleware with a stub handler and checks through `New` that `/api/v1` is guarded and nothing else is.
