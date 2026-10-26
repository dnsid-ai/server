---
status: proposed
---

# Describe the identity documents and the log in OpenAPI documents of their own

ADR 0002 generates the reference contract from `api/openapi.yaml` and leaves the spec surface out, for one reason given for all of it: the draft and the C2SP profile define the operational key, entity key and status documents and the tiled log "by semantics, host and content, not by path or JSON schema, and the log tiles are not JSON". That reason holds for the log. It does not hold for the three identity documents, which are JSON with a schema the draft fixes and which this server serves at fixed paths. Leaving them out has a cost: a reader of the OpenAPI document, an SDK author and a second implementation find no machine-readable description of what a relying party reads on every verification. OpenAPI can describe them: the omission is a choice, not a limit of the format.

The repo keeps three OpenAPI documents under `api/`, each saying what it binds:

- **The registry API** (`api/openapi.yaml`, unchanged): the reference contract under `/api/v1`, this server's own API, generated into `server/generated` as ADR 0002 says. Its paths and shapes bind a second implementation only if it adopts the contract.
- **The identity documents** (`api/identity-documents.yaml`): the status document, the entity key JWKS and the operational key JWKS. Their schemas, media types and status codes bind every registry, since a relying party reads them whatever implementation published the record. Their locations do not: a relying party takes each URL from the record's `su`, `ek` and `ku` tags, so the document says so and gives this server's paths only as an example. Code generation is limited to types, which `server` and the SDKs can use; the handlers stay hand-written, because `ku` is routed by host and the documents answer GET alone with their own cache rules.
- **The log** (`api/log.yaml`): the read surface, the checkpoint, the hash tiles, the entry bundles and the policy document, with their media types, cache headers and refusals. It restates C2SP tlog-tiles and binds nothing C2SP does not. Nothing is generated from it: the bodies are signed text and binary, and a tile index such as `x001/x234/067.p/8` spans path segments, which an OpenAPI path parameter cannot express, so the document describes the index in prose.

The routes that prepare and submit a signed log entry, `/api/v1/agent/{fqdn}/tlog/...`, stay in the registry API. They act on one agent of this registry: prepare reads its state, and submitting an ISSUANCE entry activates it. A log shared by several registries needs an API that accepts entries for any registry's agents, which is not designed yet; that API belongs in the log document when it is.

ADR 0002's paragraph on the spec surface is superseded by this one when it is accepted. Everything else in ADR 0002 stands.

## Considered options

- **Keep the spec surface out of OpenAPI.** The status quo. Rejected: the identity documents are where a relying party and an SDK most need an exact shape, and the reason given for leaving them out does not apply to them.
- **One document holding everything.** Rejected: the generator would produce handlers and request validation for routes that must stay hand-written, and one file cannot say that its `/api/v1` paths bind only adopters while its document schemas bind every registry.
- **Document the status document alone**, as a registry whose API document is derived from its routes might. Rejected: it covers one of the three documents a relying party reads, and the other two differ from it in nothing that matters here.

## Consequences

- `make generate` gains a types-only generation from the identity documents into a package beside `server/generated`; the hygiene check covers it as it covers the rest.
- The SDKs can generate or test their status and JWKS types against the identity documents, which makes a mismatch between an SDK and the draft visible outside the conformance run.
- The conformance runner still declares its own view of the wire and imports nothing of ours. Whether it validates the bodies it reads against the identity documents, from a copy under its own `testdata` as it keeps its keys, is the implementing step's choice.
- Publishing the documents to a client, at a `.well-known` path or with releases, is left to the step that needs it.
