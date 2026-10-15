# client

The generated Go client for the reference contract in [`api/openapi.yaml`](../api/README.md). For programs that import the module and operators scripting a server. The conformance runner does not use it: a scenario declares its own view of the wire, which is how it stays a black-box test (ADR 0002).

## Use

```go
c, err := client.NewClientWithResponses("https://registry.example",
    client.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
        req.Header.Set("Authorization", "Bearer "+key)
        return nil
    }))
resp, err := c.GetAgentStatusWithResponse(ctx, "agent.zone.example")
switch {
case err != nil:
case resp.JSON200 != nil: // resp.JSON200 is the AgentDetail
case resp.JSON404 != nil: // resp.JSON404.Error is the stable code
}
```

Every operation has a plain method returning `*http.Response` and a `...WithResponse` method that also parses the body into `JSON<status>` fields. `Body` always holds the raw bytes, which the transparency-log prepare routes need: the entry must be signed and resubmitted byte for byte.

## Touchpoints

- **Generated**: `openapi.gen.go` by `make generate` from `api/openapi.yaml`; do not edit it. `oapi-codegen.yaml` is the generator's configuration.
- **Imports**: the standard library and `github.com/oapi-codegen/runtime`, a small parameter-binding library that ships with the binary. Nothing of ours.
- **Imported by**: `cmd/dnsid`, the agent's command line. `cmd/dnsid-devenv` does not: it runs the server binary and reaches it only to check its health.

## Tests

```
go test -race ./client/
```

`client_test.go` starts `server.New` on an `httptest` server and fetches health and version through the client, then an unimplemented operation to check the error shape decodes.
