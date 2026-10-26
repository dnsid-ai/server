---
status: proposed
---

# Describe the identity documents and the tiled log in OpenAPI documents of their own

ADR 0002 generates the reference contract from `api/openapi.yaml` and leaves the spec surface out, for one reason given for all of it: the draft and the C2SP profile define the operational key, entity key and status documents and the tiled log "by semantics, host and content, not by path or JSON schema, and the log tiles are not JSON". That reason does not hold for the three identity documents, which are JSON with a schema the draft fixes. It holds only in part for the log, whose checkpoint and policy document sit at fixed paths under the log's base URL. Leaving both out means a reader, an SDK author and a second implementation find no machine-readable description of what a relying party reads on every verification, and the handlers that serve it are written and checked by hand.

The repo keeps three OpenAPI documents under `api/`, each saying what it binds:

- **The registry API** (`api/openapi.yaml`): the reference contract under `/api/v1`, generated into `server/generated` as ADR 0002 says. It keeps the routes that prepare and submit a signed log entry, `/api/v1/agent/{fqdn}/tlog/...`: they are served on the same host and prefix as the rest of the contract and act on one agent of this registry, and submitting an ISSUANCE entry activates it. Its paths and shapes bind a second implementation only if it adopts the contract.
- **The identity documents** (`api/documents.yaml`): the response types of the status document, the entity key JWKS and the operational key JWKS, with their media types, status codes and cache headers, and no paths. A relying party fetches each from the URL in the record's `su`, `ek` or `ku` tag, so a path would describe this server and not the protocol, and a client generator would build it into the client. The schemas bind every registry. The document also owns the draft's value types that the registry API shares, such as the lifecycle state and the revocation reason, and `api/openapi.yaml` refers to them there. Only types are generated from it; the three handlers stay hand-written, because `ku` is routed by host, and this server's paths for them are listed in [surface.md](../surface.md).
- **The tiled log** (`api/tlog-tiles.yaml`): the read surface, the checkpoint, the hash tiles, the entry bundles and the policy document, with their media types, cache headers and refusals, at paths under a base URL given as a `servers` variable, since a verifier is configured with the log's base. It restates C2SP tlog-tiles and binds nothing C2SP does not. The name says it holds the read surface, not every route with `tlog` in it.

The tiled log's handlers are generated where OpenAPI can express the route. The checkpoint and the policy document can be. A tile or entry bundle index such as `x001/x234/067.p/8` spans path segments, which this server routes with the standard library's `{index...}` wildcard and an OpenAPI path parameter cannot express: the generator would emit a one-segment pattern and the request validator would refuse the path. The work that implements this decision first tries whether a parameter or a template override carries the wildcard through both; if it does not, the tile routes stay routed by hand, return the generated types and have their responses checked against the document in the server's tests like every generated route.

ADR 0002's paragraph on the spec surface is superseded by this one when it is accepted. Everything else in ADR 0002 stands.

## Considered options

- **Keep the spec surface out of OpenAPI.** The status quo. Rejected: the identity documents are where a relying party and an SDK most need an exact shape, and the log's fixed routes can be generated like any other.
- **One document holding everything.** Rejected: one file cannot say that its `/api/v1` paths bind only adopters while its document schemas bind every registry, and an SDK wanting the document types would take the whole contract.
- **The document types in `api/openapi.yaml`.** One generation and one Go package, with no cross-file reference. Rejected: the types that bind every registry would share a file with a contract that binds only adopters, and the shared value types are exactly the ones an SDK and a second implementation need on their own.
- **The identity documents with this server's paths, generated like the contract.** Rejected: a client generated from it would carry this server's paths, and a relying party must use the record's URL.
- **The tlog write routes in the tiled log document.** Rejected: they act on this registry's agents and live under its `/api/v1`. A log shared by several registries needs an API that accepts entries for any registry's agents, which is not designed yet; that API belongs beside the read surface when it is.

## Consequences

- `make generate` gains the types from `api/documents.yaml` in a package of their own, which `server/generated` imports for the shared value types, and the generated log routes from `api/tlog-tiles.yaml`; the hygiene check covers both.
- The hand-written handlers are the three identity documents, whatever log routes the generator cannot express, and the host router.
- The SDKs can generate or test their status and JWKS types against `api/documents.yaml`, which makes a mismatch between an SDK and the draft visible outside the conformance run.
- The conformance runner still declares its own view of the wire and imports nothing of ours. Whether it validates the bodies it reads against the identity documents, from a copy under its own `testdata` as it keeps its keys, is left to the implementing work.
- Publishing the documents to a client, at a `.well-known` path or with releases, is left to the step that needs it.
