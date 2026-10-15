---
status: accepted
---

# Generate the reference contract's handlers and client from an OpenAPI document

The reference contract under `/api/v1` is this server's own API, not the draft's. Two things describe it today: the dnsid-go client, which fixes the wire shapes, and the table in [surface.md](../surface.md), which lists the routes in prose. Nothing checks one against the other, and from slice 2 on every handler would decode its own request by hand.

From step 1.5 the contract is a hand-maintained OpenAPI document, `api/openapi.yaml`, and `oapi-codegen` in its standard-library mode generates from it the request and response types, a `ServerInterface` and the `ServeMux` registration in the `server` package, and a client in a `client` package. The handlers are the methods that implement the interface on the struct `server.New` builds from `Deps`. The mux stays the standard library's, so the plan's Go shape rule holds. The package map in [architecture.md](../architecture.md) gains `client` when the step lands; `api/` holds only the document. Generated files are committed and CI fails when they are stale, as it already does for `NOTICE.txt`.

The document is the source of truth, which is the reverse of the commercial product, where a script derives the document from the registered routes. Deriving from code would mean porting that script, and a document can be reviewed as the contract before the code exists, which is what scenario-first asks for. The product's document, filtered to the routes in surface.md, seeds this one, so the shapes dnsid-go already sends keep working. A change to the contract is a change to the document first; a breaking one is a minor bump, as the pre-1.0 rule says. If dnsid-go's types are one day generated from the product's document, the two documents must agree on the routes both describe, and the conformance suite is the check.

Where dnsid-go already defines a wire shape, the document binds the schema to that Go type with `x-go-type`, so the generator emits an alias instead of a struct and the server, the client and the SDK share one definition. The document still lists the properties, as documentation; dnsid-go is authoritative for those shapes, and a change to them is a dnsid-go release, not an edit here. Shapes dnsid-go has no type for, such as the health and version bodies, the error body and the API key routes, stay generated. The price is that the server emits every field of the SDK's struct, including the ones it has no value for.

The spec surface is left out. The operational key, entity key and status documents and the tiled log are defined by the draft and the C2SP profile by semantics, host and content, not by path or JSON schema, and the log tiles are not JSON. They stay hand-written in `server`.

The conformance runner does not use the generated client. A scenario declares its own view of the wire, as `server-health` does, and uses dnsid-go where dnsid-go can make the request, because that is what proves SDK compatibility. A runner built on the server's own client would agree with the server by construction. The generated client serves `cmd/dnsid-devenv`, operators and programs that import the module.
