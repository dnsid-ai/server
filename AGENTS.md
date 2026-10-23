# Open DNSid Server

The open-source server half of the DNSid protocol. Module path `github.com/dnsid-ai/server`.

## Where things are decided

- `docs/implementation-plan.md` is the work queue: slices of pull-request-sized steps, each landing something testable. Take the next unchecked step, write or port its conformance scenario first, implement until it passes, tick the box in the same pull request.
- `docs/conformance.md` describes the runner (`cmd/dnsid-conformance`), the only acceptance gate.
- `docs/surface.md` says which behaviour the spec mandates and which is this server's replaceable contract.
- `docs/architecture.md` is the package map and import graph.
- `docs/configuration.md` is the operator's reference for the configuration file; `docs/plugins.md` is how to add a plugin, an implementation of a replaceable part.
- `docs/adr/` records a surprising, hard-to-reverse choice; nothing else needs one.
- `docs/design.md` is the design as written before the code: the audiences, the seams an importer attaches through, and the trade-offs. The documents above are current where they disagree with it.
- `GLOSSARY.md` fixes the vocabulary. Use its terms in code, comments and docs.

## Conventions

`NOTICE.txt`, `go.sum` and the oapi-codegen output are generated; run `make tidy generate notices` after changing dependencies or `api/openapi.yaml`, since the repo-hygiene workflow fails when any is stale.

- Every published URL, issuer and log origin derives from the operator's configuration. Nothing is hard-coded to one operator.
- Extension points are small interfaces defined where they are consumed, each with a working default, so the server runs with nothing else configured.
- One internal tenant. Nothing on the wire, in configuration or in the CLI names an organisation.
- The container does not terminate TLS, has one HTTP port, one volume at `/data`, and is a single writer.
- Pre-1.0: a breaking change is a minor bump with no shim.
- Commit messages carry no `Co-Authored-By` trailer for an agent.
- Tests load key material from `testkeys` by file name (`testkeys/keys/README.md` lists the keys) rather than generating or inlining it; a test generates a key only when freshness is the point.
