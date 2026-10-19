---
status: proposed
---

# Keep the conformance scenarios in Go, write them in Gherkin under godog, or run them under `go test`

The conformance runner is a hand-written harness: `Scenario`, `Step`, `Target`, `Run`, `Report` and `List` in `conformance`, the catalogue in `conformance/scenarios`, and `cmd/dnsid-conformance` around them ([conformance.md](../conformance.md)). Its scenario, step, tag and report layer overlaps with what Cucumber-style tools provide, so once `agent-register` and `agent-challenge` landed as the first scenarios with shared state the question is whether to keep it. The end of slice 2 is the last cheap point to change course: after slice 7 the log scenarios would have to move too. Under every option the code that plays the agent, key generation, signing, HTTP, DNS resolution and JWKS hosting, stays Go, and the scenario IDs, step names, suites, the release set and the report shape carry over. Only the scenario layer and the reports differ.

This ADR records the three options against the harness as it stands on this branch and leaves the choice open. The Gherkin forms of the two slice 2 scenarios are in [0004/](0004/), written step for step against the Go in `conformance/scenarios` so the two can be read side by side; they are documents, not fixtures. The numbers below come from a throwaway godog spike that ran those features, and a `go test -c` port, against `dnsid-server serve`.

## What the harness does today

Statuses PASS, FAIL and PRECONDITION, where a PRECONDITION carries a stable code (`self_managed_disabled`, `target_unreachable`) and an unreachable target exits 2; the SKIPPED marker for a scenario left out with `--skip`, which stays in the report; the `required` tag and `--release`, which fails the run when a required scenario did not PASS and lists those scenarios first; JSON, Markdown and pretty reports, the Markdown one posted on every pull request by CI; `--list`, the scenarios and their step names without touching the target; the black-box rule, a depguard rule that forbids any server import under `conformance`, with the harness itself standard library only and the scenarios adding dnsid-go. Three kinds of reader meet a scenario: this repo's CI, which needs the exit code and the Markdown; an SDK team, which needs to know what the server promises; a second implementer, who needs to run the suite and read what failed.

The harness is 821 lines (`conformance`) plus 277 (`cmd/dnsid-conformance`) and their tests, 453 and 320. The two scenarios are 541 lines of Go together, of which roughly a quarter is the agent plumbing that stays under every option.

## Option 1: keep the custom runner

Everything in the list above exists, is tested, and is ours. The cost is that it is ours: a new report format, a junit file for another CI system, say, is written here, and every scenario is Go, so an SDK team or a second implementer learns what is checked by reading Go or by reading `--list`, which names the steps but not the assertions. What it buys is exact fit: PRECONDITION with its code and exit 2, SKIPPED in the report, `required` and `--release`, three formats and the CI comment, `--list`, scenarios in catalogue order, no third-party code in the harness, one static binary with its own flags that a second implementer runs with `--base-url`. A step is a Go function with the assertion beside the request, and a failure message says which request returned what.

## Option 2: godog over Gherkin features

Feature files carry the scenarios, Go step definitions bind each sentence to a request or an assertion, and a test function or a `main` hands both to `godog.TestSuite`. In the spike the two features are 34 and 56 lines (24 and 39 without comments), the step definitions 285 lines of Go for both scenarios, and the plumbing 183 lines, against 541 lines of Go today. The Go does not shrink; it changes shape. An assertion becomes a reusable sentence, `the body carries "status" "VERIFICATION"` is one definition used seven times, and the feature file reads as a list of what the registry promises, which is what an SDK team or a second implementer wants and what nothing on this branch gives them today.

Against the harness: godog's statuses are passed, failed, pending, skipped, undefined and ambiguous. PRECONDITION maps to pending, but godog records a pending step with no error, so the code is dropped from every built-in format; it would travel as an attachment or through a custom formatter. Without `--strict` a pending scenario exits 0 and with it exits 1, the same as a FAIL; there is no exit 2 for an unreachable target unless the wrapper adds one. Filtering by tag removes a scenario from the run and from the report, so the SKIPPED marker needs a hook returning `ErrSkip` behind a `--skip` flag of our own. `required` is a tag and `--release` is a pass over godog's results, custom either way. Formats are cucumber JSON, events, junit, pretty and progress; Markdown and the required-first section are a custom formatter, and the JSON shape becomes cucumber's, keyed by step text, so anything reading ours changes. There is no `--list`: `--godog.definitions` prints step definitions, not scenarios, and the nearest thing is the feature file itself. Gherkin has no step-level tags, so the stable step names are comments godog cannot see, and a report names a step by its sentence; `--skip` and any front end key on sentences, or on scenario names. Scenarios run in file-name order (`agent-challenge` before `agent-register` in the spike) unless each path is given on its own. The black-box rule is untouched, but the harness stops being standard library only: ten modules join the graph (godog, gherkin, messages, go-memdb, go-immutable-radix, golang-lru, go-uuid, cobra, pflag, mousetrap), three of them MPL-2.0, the first in `NOTICE.txt`. The binary grows from 14.0 to 16.6 MB. A second implementer still runs one binary built from this module, with the features embedded through `Options.FS`, and sees `--godog.*` flags beside ours.

## Option 3: `go test` with a `-c` binary

Each scenario is a test function whose steps are ordered subtests; `go test -c` builds a binary a second implementer runs with `-base-url`. The spike is 364 lines of Go for both scenarios plus the same 183 of plumbing: the step bodies are the branch's closures nearly line for line, and the glue is about fifty lines, a `scenario` helper that stops at the first subtest that did not pass (a failed subtest does not stop its siblings on its own), a precondition type and the two test functions. The harness and the command go away except what that glue re-creates.

Against the harness: the statuses are pass, fail and skip. PRECONDITION is `t.Skip`, and a skipped step leaves its parent PASS: in the spike an unreachable target skipped both scenarios and exited 0, with the code only in the skip message. `--skip` is `-test.skip` or `-run`, also a skip, so the two are told apart by message alone, as the issue says. `required` and `--release` have no counterpart beyond naming or a map in the helper. Reports are `-test.v` text and the test2json event stream; no Markdown, no tally, no required-first section, so the CI comment needs a converter. `-test.list` prints the two top-level tests and not their steps, which exist only once they run. Custom flags work and sit beside some thirty `-test.*` flags in `-h`; environment variables need flag code. The black-box rule and the standard-library-only harness are unchanged and no module is added; the binary is 11.9 MB. `go install` cannot build a test binary, so a second implementer needs a release artifact or the Go toolchain.

## Measured

| | Custom runner (branch) | godog | `go test -c` |
|---|---|---|---|
| `agent-register`, scenario text | 244 lines Go | 34 lines Gherkin | in the 364 below |
| `agent-challenge`, scenario text | 297 lines Go | 56 lines Gherkin | in the 364 below |
| Go behind both scenarios | the 541 above | 285 step definitions + 183 plumbing | 364 + 183 plumbing |
| Harness and command | 1,098 lines, ours | godog + custom formatter, `--skip`, `--release`, exit codes | about 50 lines of glue |
| Modules added | 0 | 10 (3 MPL-2.0) | 0 |
| Binary | 14.0 MB | 16.6 MB | 11.9 MB |
| Second implementer installs | the binary | the binary, features embedded | the test binary, from a release or `go test -c` |

## The question

Who reads a scenario? If the answer is this repo's CI and whoever maintains the server, the custom runner already does everything on the list and `go test` does less for less code; if the answer includes an SDK team or a second implementer who should see what the registry promises without reading Go, only Gherkin gives them that, and the price is rebuilding PRECONDITION codes, SKIPPED, `--release`, the Markdown report, `--list`, exit 2 and catalogue order around godog, plus ten modules under the harness that is standard library only today, for scenarios whose Go does not get smaller. Is a feature file that an SDK team and a second implementer will actually read worth that, or is `--list` enough for them?
