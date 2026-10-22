---
status: accepted
---

# Run the conformance scenarios as Gherkin feature files under godog

The conformance runner is a hand-written harness: `Scenario`, `Step`, `Target`, `Run`, `Report` and `List` in `conformance`, the catalogue in `conformance/scenarios`, and `cmd/dnsid-conformance` around them ([conformance.md](../conformance.md)). Its scenario, step, tag and report layer overlaps with what Cucumber-style tools provide. Now that `agent-register` and `agent-challenge` have landed as the first scenarios with shared state, the question is whether to keep it. The end of slice 2 is the last cheap point to change course; after slice 7 the log scenarios move too.

Under every option the code that plays the agent (key generation, signing, HTTP, DNS resolution, JWKS hosting) stays Go, and the scenario IDs, suites, release set and report shape carry over. Only the scenario layer and the reports differ. This ADR sets the three options against the harness as it was when the question was asked, and records the choice.

The measurement used Gherkin forms of the two scenarios of the time, `agent-register` and `agent-challenge`: a Background that brings an agent to a starting state, then one short independent scenario per behaviour, eleven in all, each tagged with its stable name. The Go chained thirteen steps through two scenarios. The numbers come from a throwaway godog spike that ran them, and a `go test -c` port in the same shape, both against `dnsid-server serve`. The challenge route was removed after the measurement (#80), so the catalogue the decision landed with is smaller: five scenarios in two features, under `conformance/features/core`.

## What the harness does today

- Statuses PASS, FAIL and PRECONDITION. A PRECONDITION carries a stable code (`self_managed_disabled`, `target_unreachable`), and an unreachable target exits 2.
- The SKIPPED marker: a scenario left out with `--skip` stays in the report.
- The `required` tag and `--release`, which fails the run when a required scenario did not PASS and lists those scenarios first.
- JSON, Markdown and pretty reports. CI posts the Markdown on every pull request.
- `--list`: the scenarios and their step names, without a target.
- The black-box rule: depguard forbids any server import under `conformance`. The harness is standard library only; the scenarios add dnsid-go.
- Three readers. This repo's CI needs the exit code and the Markdown. An SDK team needs to know what the server promises. A second implementer needs to run the suite and read what failed.

The harness is 821 lines (`conformance`) plus 277 (`cmd/dnsid-conformance`), with 453 and 320 lines of tests. The two scenarios are 541 lines of Go, about a quarter of it the agent plumbing that stays under every option. Nothing in the harness requires a scenario to be a chain of dependent steps. That was a choice in step 2.2, and the catalogue can hold eleven small scenarios over the same agent code.

## Option 1: keep the custom runner

Everything in the list exists, is tested, and is ours. That is also the cost: a new report format, say junit for another CI system, is written here, and an SDK team or a second implementer learns what is checked by reading Go or `--list`, which names the steps and not the assertions. What it buys is an exact fit for every item in the list, one static binary with its own flags, and a failure message that says which request returned what.

## Option 2: godog over Gherkin features

Feature files carry the scenarios, Go step definitions bind each sentence to a request or an assertion, and a test function or a `main` hands both to `godog.TestSuite`. In the spike the two features are 38 and 69 lines (29 and 55 without comments), the step definitions 306 lines of Go behind seventeen sentences, and the plumbing 183 lines, against 541 lines of Go today. The Go changes shape without shrinking. A request is a sentence reused across scenarios, one definition checks an answer against a data table of fields, and the feature file is the list of what the registry promises, which no file on this branch gives an SDK team or a second implementer. Independence costs set-up: the Background registers an agent for every scenario, ten registrations a run where the Go makes two.

## Option 3: `go test` with a `-c` binary

Each behaviour is a test function, four helpers bring an agent to a state (fresh, registered, provisioning, activated), and `go test -c` builds a binary a second implementer runs with `-base-url`. The spike is 406 lines of Go plus the same 183 of plumbing: 234 lines of step bodies, the branch's closures nearly line for line, eleven tests of four to seven lines, 34 lines of helpers and a `check` that turns a precondition into a skip. The harness and the command go away except what that glue re-creates. A run makes the same ten registrations godog does.

## Against the harness

| Harness today | godog | `go test -c` |
|---|---|---|
| PASS, FAIL, PRECONDITION with a code; exit 2 when unreachable | passed, failed, pending. A pending step loses its error, so the code needs an attachment or a custom formatter. Pending exits 0, or 1 with `--strict`, the same as a failure; exit 2 needs a wrapper. An unreachable target pends all eleven scenarios at their Background. | pass, fail, skip. A precondition is `t.Skip` with the code in the message. An unreachable target skipped all eleven tests and exited 0. |
| SKIPPED stays in the report | A tag filter drops the scenario from the report. SKIPPED needs a `Before` hook returning `ErrSkip` behind a `--skip` flag of ours. | `-test.skip` or `-run`, also a skip, told from a precondition by message alone. |
| `required` and `--release` | A tag, and a custom pass over the results. | A map in the helper. |
| JSON, Markdown, pretty; the CI comment | cucumber JSON, events, junit, pretty, progress. Markdown and the required-first section are a custom formatter; the JSON shape becomes cucumber's. | `-test.v` text and test2json. The CI comment needs a converter. |
| `--list` | None; the feature file is the nearest thing. A scenario's tag is its stable name: `--godog.tags=@replay` ran one scenario, `~@replay` ran ten. | `-test.list` names the eleven tests and `-run` selects one. |
| Black box; standard library only | The rule holds. Ten modules join the graph (godog, gherkin, messages, go-memdb, go-immutable-radix, golang-lru, go-uuid, cobra, pflag, mousetrap), three of them MPL-2.0, the first in `NOTICE.txt`. | Unchanged; no module added. |
| One static binary with `--base-url` | One binary with the features embedded through `Options.FS`; `--godog.*` flags beside ours. Scenarios run in file-name order unless each path is given on its own. | A test binary from a release or `go test -c`, since `go install` cannot build one. `-base-url` sits beside some thirty `-test.*` flags, and environment variables need flag code. |

## Measured

| | Custom runner | godog | `go test -c` |
|---|---|---|---|
| `agent-register` | 244 lines Go, 1 scenario of 3 steps | 38 lines Gherkin, 3 scenarios | 3 tests |
| `agent-challenge` | 297 lines Go, 1 scenario of 10 steps | 69 lines Gherkin, 8 scenarios | 8 tests |
| Go behind both | 541 lines | 306 step definitions (17 sentences) + 183 plumbing | 406 + 183 plumbing |
| Results a run reports, registrations it makes | 2, 2 | 11, 10 | 11, 10 |
| Harness and command | 1,098 lines, ours | godog + custom formatter, `--skip`, `--release`, exit codes | about 90 lines of glue |
| Modules added | 0 | 10 (3 MPL-2.0) | 0 |
| Binary | 14.0 MB | 16.6 MB | 11.9 MB |

## The question

Who reads a scenario? Many small independent scenarios are available under every option, so the shape does not decide. If the readers are this repo's CI and whoever maintains the server, the custom runner already does everything in the list and `go test` does less for less code. If they include an SDK team or a second implementer who needs to see what the registry promises without reading Go, only Gherkin gives them that. Its price is rebuilding PRECONDITION codes, SKIPPED, `--release`, the Markdown report, `--list`, exit 2 and catalogue order around godog, and ten modules under a harness that is standard library only today, for scenarios whose Go does not get smaller. Is a feature file that an SDK team and a second implementer read worth that, or is `--list` enough for them?

## Decision

Option 2, with godog as the runner and nothing of ours around it. The feature files are what an SDK team and a second implementer read, and the items in the harness list that nothing exercised yet were not rebuilt.

- `cmd/dnsid-conformance` is godog's flags beside `--base-url`, the embedded feature files, the step definitions and godog's exit code. Reports are godog's formatters plus two of ours, `pretty` (one line per scenario under its suite) and `markdown` (what the PR comment carries), registered the way godog's own are and rendered from the same store; godog's step-by-step pretty stays as `verbose`. Suites are directories under `features/`, named on the command line in the order to run.
- A precondition is `godog.ErrSkip` wrapped with the registry's code, so a target that lacks a feature skips the scenario rather than failing it; the code is in the step's error, not in a status of its own. An unreachable target fails with `target_unreachable` in the step's error rather than a distinct exit code. PRECONDITION codes as a status, SKIPPED rows for `--skip`, `--release`, `--list` and exit 2 for unreachable are gone; each can come back as a hook or a formatter when a slice needs it.
- The `scenarios` package folded into `conformance`, since there is no harness for it to be separate from. The feature files written for this ADR moved there; `agent-challenge.feature` went with its route.
- Seven modules shipped with the binary: godog, gherkin and messages (MIT), three hashicorp modules (MPL-2.0) and pflag (BSD-3-Clause). The black-box rule is unchanged: depguard still refuses any import of ours under `conformance`.
