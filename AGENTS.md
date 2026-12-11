# Open DNSid Server

The open-source server half of the DNSid protocol. Module path `github.com/dnsid-ai/server`.

## Where things are decided

- Open issues are the work. An issue's blocked-by links say what lands first, and its "Done when" section names the check that proves it.
- `docs/conformance.md` describes the runner (`cmd/dnsid-conformance`), the acceptance gate for behaviour on the wire.
- `docs/surface.md` says which behaviour the spec mandates and which is this server's replaceable contract.
- `docs/architecture.md` is the package map and import graph.
- `docs/configuration.md` is the operator's reference for the configuration file; `docs/plugins.md` is how to add a plugin, an implementation of a replaceable part.
- `docs/adr/` records a surprising, hard-to-reverse choice; nothing else needs one.
- `docs/design.md` is the design as written before the code, kept as history: don't read it unless a task asks about the original intent. The documents above are current where they disagree with it, and it is not updated to match them.
- `GLOSSARY.md` fixes the vocabulary. Use its terms in code, comments and docs.

## Conventions

`THIRD_PARTY_NOTICES`, `go.sum` and the oapi-codegen output are generated; run `make tidy generate notices` after changing dependencies or `api/openapi.yaml`, since the repo-hygiene workflow fails when any is stale. go-licenses follows imports rather than `go.mod`, so run `make notices` after the code imports a new dependency; run any earlier, it leaves out that dependency's own dependencies. A new generated file is checked by adding its make target to that workflow's list. A new Go file, shell script or Dockerfile gets its Apache 2.0 header from `make headers`. If go-licenses reports "does not have module info" for the standard library, run `GOROOT=$(go env GOROOT) make notices`.

- A pull request is one testable step and lands with the check that proves it: the cheapest one that would fail if the change were wrong. Behaviour on the wire gets a conformance scenario; a plugin, its part's contract test such as `storetest`; internal behaviour, a unit or registry test; docs or CI, the check itself. Where the check can run before the change, write it first and watch it fail.
- Split an issue that needs two such steps into two issues.
- Every published URL, issuer and log origin derives from the operator's configuration. Nothing is hard-coded to one operator.
- The smallest change that works wins: code that does not exist cannot break. Before building a mechanism, measure the simplest alternative, such as a dependency's option or a changed constant, and build only what it leaves undone.
- Extension points are small interfaces defined where they are consumed, each with a working default, so the server runs with nothing else configured.
- One internal tenant. Nothing on the wire, in configuration or in the CLI names an organisation.
- The container does not terminate TLS, has one HTTP port, one volume at `/data`, and is a single writer.
- Pre-1.0: a breaking change is a minor bump with no shim.
- Commit messages carry no `Co-Authored-By` trailer for an agent.
- Code, docs, issues and commit messages cite only this repository, public specifications and the public SDKs.
- The reference contract takes the specification's names, and dnsid-go's `/v2` client follows the contract (ADR 0009). Error codes are this server's own, lower case, one spelling on every route.
- The `ku`, `ek` and `su` documents answer only the methods a known client sends, GET today.
- `server` handlers check what the validator cannot, call one `registry` method and map its errors to codes. Sequencing, recovery and edge cases live in `registry`.
- A context is never detached with `context.WithoutCancel`: we own the stack, so a lifetime problem is solved by the design. Don't invent a timeout or a grace period; every duration in the code states where its value comes from.
- A dependency such as the authenticated principal is passed explicitly, through the router or a signature. Don't add a `context.Context` value; the keys `server` already has predate this rule.
- A workflow cache is keyed on the dependencies, never the commit, and saved only from main. Add one only when a cold run shows it pays for its restore.
- The conformance runner needn't be perfect. A gap in it that cannot make it pass a wrong server or fail a correct one is a review nit, not an issue.
- Comments are at most two sentences unless they carry godoc a caller needs, such as the exact error returned. Reasoning goes in the docs, the commit body or the pull request.
- Tests load key material from `testkeys` by file name (`testkeys/keys/README.md` lists the keys) rather than generating or inlining it; a test generates a key only when freshness is the point.

## Working with agents

- Public writing an agent posts says so: a comment or reply, inline or not, starts with `[agent comment]`, and a pull request or issue body ends with a footer saying an agent generated it.
- A question about a design choice is not a request to change it. Answer, offer the change, and wait.
- A task file's design is a hypothesis. When a measurement shows a simpler path, report the numbers and ask before building.
- Each round of changes on a branch is a new commit. Never amend or squash a branch; squashing happens at merge.
- Before cutting a branch, fetch origin and check the state of every pull request the work depends on; reports and notes go stale within hours.
- Open one pull request at a time. Commit locally until it is open; then fetch, merge what others pushed to the branch, and push later commits to it without forcing. Never merge unless asked.
- A pull request description is one sentence on what the diff holds, `Closes #N` when there is an issue, and one sentence per bullet. The mechanism and the alternatives go in the commit body.
- A CI check that fails on something unrelated to the change is diagnosed and fixed at its cause in the same pull request, not rerun.
