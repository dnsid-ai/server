# dnsid-conformance

A black-box runner that checks whether a registry behaves as a DNSid registry. It is the acceptance gate for this server and the compatibility test for any other implementation. The design and the suite table are in [docs/conformance.md](../../docs/conformance.md); this file is about using the tool and extending it.

## How it works

The runner reaches the target the way a client does: over HTTP, with nothing shared with the server but dnsid-go. One package and this command make it up:

- `conformance` holds the feature files under `features/<suite>/`, embedded as `Features`; `Steps`, which binds their sentences to the code that plays the agent; `Target`, the HTTP client the steps reach the registry with; and the `dnsid-pretty` and `dnsid-markdown` report formats. It may use godog and dnsid-go, nothing else.
- `cmd/dnsid-conformance`, this directory, hands `Features` and `Steps` to [godog](https://github.com/cucumber/godog) with the target in the context, and exposes godog's flags as its own.

A depguard rule in `.golangci.yml` refuses an import of any other package of ours from under `conformance`, so a step cannot borrow a type from the server. That is what makes the runner a black-box test.

A run goes like this:

1. `--base-url` names the target. The suites to run are positional, in the order given; none means every suite that has scenarios, in table order.
2. godog runs every scenario in those suites' feature files, features in file-name order and scenarios in file order, unless `--tags` excludes it.
3. A scenario's steps run in order, the Background's first. The first step that does not pass ends the scenario.
4. godog prints the report in the chosen `--format` and the exit code says what happened.

A step definition returns `nil` for a pass, `godog.ErrSkip` wrapped with the reason when the target says it lacks what the step needs, and any other error when the target is wrong. "Cannot be reached" is named `target_unreachable` in the error: the name did not resolve, nothing accepted the connection, or the target did not answer in time. A malformed answer is the target's behaviour and so a plain failure.

| Exit code | When |
|---|---|
| 0 | every scenario passed |
| 1 | a scenario failed |
| 2 | bad flags, a `--base-url` that is not an http or https origin, an unknown suite, or a suite with no scenarios yet |

`scripts/conformance-image.sh` runs every suite against the image in CI, where the Conformance workflow posts the report as a comment on the pull request.

## Usage

```
dnsid-conformance --base-url http://localhost:8080                  # every suite that has scenarios
dnsid-conformance --base-url http://localhost:8080 core             # one suite
dnsid-conformance --base-url http://localhost:8080 --tags=@register # one scenario
dnsid-conformance --base-url http://localhost:8080 --format dnsid-pretty,dnsid-markdown:report.md
dnsid-conformance --definitions                                     # the sentences a feature file may use
```

`--format` is `dnsid-pretty` (the default: one line per scenario under its suite, coloured unless `--no-colors`), `dnsid-markdown` (the tables CI posts on a pull request), or godog's `pretty` (step by step), `progress`, `cucumber`, `events` and `junit`; `name:file` sends a format to a file and a comma runs several at once. Run `dnsid-conformance -h` for every flag.

## Adding a scenario

Scenarios live in `conformance/features/<suite>/`, one file per feature named after it. Each scenario carries a tag that names it, a Background brings the agent to the state the feature starts from, and a data table says what an answer must hold.

```gherkin
# features/core/agent-register.feature
Feature: agent-register
  A registry creates a managed agent from an operational key alone and
  names it under its zone.

  Background:
    Given the runner holds a fresh operational key

  @register
  Scenario: registering with a key and no domain creates a managed agent
    When it registers a managed agent with that key and no domain
    Then the registry answers 201 with:
      | id     | <non-empty>  |
      | domain | <normalised> |
      | status | VERIFICATION |
```

Each sentence is bound in `Steps` to a method of `world`, the state one scenario's steps share; the step bodies are in `steps.go` and the code that plays the agent, its key and the request shapes, in `agent.go`. A sentence that exists is reused as it is; `the registry answers (\d+) with:` checks any JSON answer against a table of field paths and literals, with the markers `<non-empty>`, `<normalised>` and `<as registered>` for what a literal cannot say. A scenario that needs a registered agent starts from `Given it has registered a managed agent with that key`. `dnsid-conformance --definitions` lists every sentence.

Then:

1. Put the feature file under the suite's directory. That is the whole registration: `Features` embeds every file there.
2. Keep the scenario's tag and the step texts stable once they have appeared in a report; `--tags` keys on the tag and the report names the step.
3. For a new sentence, add a `world` method and bind it in `Steps`. Return `godog.ErrSkip` wrapped with the registry's code, such as `self_managed_disabled`, when the target reports it lacks the feature. Reserve a failure for behaviour the target got wrong.
4. Test it next to the feature against an `httptest` stub of the target: a passing shape, each failing shape, and the skip, running the suite with `--tags` through godog as `conformance_test.go` does and checking the report. Then run it against `dnsid-server serve` and watch it fail before implementing the server side, as `docs/implementation-plan.md` asks.

`Target` offers `Get`, `Post` and `Do`, and a step reaches it with `conformance.TargetFrom(ctx)`. Add a helper there when a second feature needs the same request shape; transport errors must keep being named `target_unreachable`. Anything that plays the agent belongs beside it: key generation, log entry signing, and record parsing with dnsid-go.
