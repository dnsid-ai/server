---
status: accepted
---

# Generate the reference contract's handlers from an OpenAPI document

The reference contract under `/api/v1` is this server's own API, not the draft's. Two things describe it today: the dnsid-go client, which fixes the wire shapes, and the table in [surface.md](../surface.md), which lists the routes in prose. Nothing checks one against the other, and from slice 2 on every handler would decode its own request by hand.

From step 1.5 the contract is a hand-maintained OpenAPI document, `api/openapi.yaml`, and one run of `oapi-codegen` in its standard-library mode with the strict server enabled generates everything from it into `server/generated`: the request and response types, a `StrictServerInterface` whose methods take a typed request object and return a typed response object, the adapter that turns an implementation of it into the plain `ServerInterface`, and the `ServeMux` registration. The handlers are the methods of the struct `server.New` builds from `Deps`; `New` wraps it in the adapter and registers it on the mux it returns. The mux stays the standard library's, so the plan's Go shape rule holds. Generated files are committed and the repo-hygiene workflow fails when they are stale, as it does for `NOTICE.txt`.

The generated package is exported, not internal. A program that imports the module needs the interface and the registration to implement the contract with handlers of its own or to add routes beside these, and the struct `New` builds is unexported, so exporting the generator's plumbing hands nobody a second way to build this server. One generation run into one package also means every wire shape has one Go definition in the module without any further arrangement; an earlier layout generated the types into `api` and the interface into an internal package, and needed an OpenAPI Overlay and a test to keep the second package aliasing the first.

The document is the source of truth, which is the reverse of the commercial product, where a script derives the document from the registered routes. Deriving from code would mean porting that script, and a document can be reviewed as the contract before the code exists, which is what scenario-first asks for. The product's document, filtered to the routes in surface.md, seeds this one, so the shapes dnsid-go already sends keep working. A change to the contract is a change to the document first; a breaking one is a minor bump, as the pre-1.0 rule says. If dnsid-go's types are one day generated from the product's document, the two documents must agree on the routes both describe, and the conformance suite is the check.

Where dnsid-go already defines a wire shape, the document binds the schema to that type with `x-go-type`, so the server and the SDK share one definition. The document still lists the properties, as documentation; dnsid-go is authoritative for those shapes, and a change to them is a dnsid-go release, not an edit here. The price is that the server emits every field of the SDK's struct, including the ones it has no value for. Shapes dnsid-go has no type for, such as the health and version bodies, the error body and the API key routes, are generated once, in `server/generated`.

The generated code binds path, query and header parameters and decodes a JSON request body, answering 400 through the server's error hook when it cannot; it checks no schema constraint, so an enum or a length limit in the document is documentation until a handler enforces it. Each handler rejects a value outside the document's constraints itself. A validation middleware that checks every request against the document is the alternative if those checks start repeating.

No client is generated. Nothing in the module needs one: the conformance runner must not use it, and `cmd/dnsid-devenv` talks to the server through dnsid-go. Anyone who needs a client can generate one from the document; the client mode is a config line away if a binary here ever does.

The spec surface is left out. The operational key, entity key and status documents and the tiled log are defined by the draft and the C2SP profile by semantics, host and content, not by path or JSON schema, and the log tiles are not JSON. They stay hand-written in `server`.

The conformance runner does not use the generated package. A scenario declares its own view of the wire, as `server-health` does, and uses dnsid-go where dnsid-go can make the request, because that is what proves SDK compatibility. A runner built on the server's own types would agree with the server by construction.
