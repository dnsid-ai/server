# Server conformance

`dnsid-conformance` is a black-box runner that exercises a registry over HTTP and DNS and reports whether it behaves as a DNSid registry. It is the acceptance gate for this server and the compatibility test for any other implementation. It never imports server code. The scenarios are Gherkin feature files run under [godog](https://github.com/cucumber/godog) (ADR 0004), so you can read what the runner checks without reading Go. The runner's flags, formats and exit codes are godog's.

## Two kinds of behaviour

- **Spec suite.** What the IETF draft and the C2SP log extension require of a registry. The runner reaches it the way a relying party does: resolve the agent's `_dnsid` TXT record, parse it with dnsid-go, and follow the `ku`, `ek`, `su` and `lr` URLs. It needs an agent name and a resolver, nothing else.
- **Reference suites.** The HTTP API this server defines for registering and operating agents. A second implementation adopts them for compatibility with the DNSid SDKs, not because the protocol demands them.

## Suites

Every scenario belongs to exactly one suite, the directory its feature file is in under `conformance/features`. A target adopts suites in this order.

| Suite | Covers | Needs |
|---|---|---|
| `spec` | TXT record, operational key, entity key, status service, log checkpoint and tiles | `--agent-fqdn`, `--resolver` |
| `core` | health, register, the entity's name refused, an agent at a zone apex (with `--apex-zone`, skipped otherwise, once per registry since a zone has one apex), status, operational key on the agent's name, entity key, record, its signature and its republication, status service, events, revoke, list | `--base-url` |
| `auth` | API keys, admin and member roles, reject | `--base-url`, an admin key |
| `lifecycle` | retire, key rotation | `--base-url` |
| `oidc` | discovery, token exchange | `--base-url` |
| `tlog-write` | issuance prepare and signed event submission | `--base-url` |
| `self-managed` | registration where the agent hosts its own keys | `--base-url`, the runner hosts the agent |

Against this server the `core` suite creates an agent and passes its name to the `spec` suite, so one invocation can run both. The `core` suite also fetches an agent's documents on the agent's own name, where the registry serves them, and the entity key on the entity's. The runner has no resolver until the `spec` suite's harness lands, so it sends such a request to `--base-url` with the URL's host in the `Host` header, which is what the registry routes on. The feature file reads as if the runner had fetched the URL.

## Scenarios

A scenario is one behaviour of a registry, written in Gherkin in a feature file under `conformance/features/<suite>/`, one file per feature such as `agent-register`. The feature file is the list of what a registry promises. The `conformance` package binds each sentence to the code that plays the agent; `cmd/dnsid-conformance` hands the files and the bindings to godog.

Scenarios are independent. A Background brings the agent to the state the feature starts from, and each scenario registers its own agent, so none depends on another having run. Each scenario carries a tag that names it, such as `@register`, which `--tags` selects (`--tags=@register`) or excludes (`--tags=~@register`). Within a suite, features run in file-name order and scenarios in file order.

A Scenario Outline runs once per row of its Examples table, whose first column names the case; the reports name a row by the tag and that cell, as `register-malformed: a private key`. The malformed registrations are a corpus under `conformance/testdata/requests`, one file per request, which the runner posts exactly as the file holds it. `conformance/testdata/README.md` describes each file and the outline says what each must get.

## Outcomes

A scenario passes, fails at the first step that does not pass, or is skipped; the outcomes are godog's. A failed step's error names the request and what came back: `POST /api/v1/agent returned HTTP 200 with no error code in the body, want 201`. When the runner cannot reach the target at all, the error says `target_unreachable` and carries the dial error. A reader can tell a target that is down from one that is wrong.

A target that lacks what a scenario needs says so with a stable error code such as `self_managed_disabled` on the request that needed it, the registration. The rest of that scenario is skipped. The same code on any other route is a plain failure. The `dnsid-pretty` and `dnsid-markdown` reports list it as SKIPPED; godog's own formats count it as passed and show the skipped steps in the steps tally.

Undefined, pending and ambiguous steps fail the run (`--strict` is on). They are faults in the runner, not in the target. With `--stop-on-failure`, the scenarios after the first failure are listed as NOT RUN.

## Invocation

```
dnsid-conformance --base-url http://localhost:8080                 # every suite that has scenarios
dnsid-conformance --base-url http://localhost:8080 core spec       # these suites, in this order
dnsid-conformance --base-url http://localhost:8080 --tags=@register
dnsid-conformance --base-url http://localhost:8080 --apex-zone apex.example.test   # the apex scenario too
make up CONFORMANCE=1                                              # the compose stack, then the suite with the apex scenario
make up CONFORMANCE=1 TUI=1                                        # the same, stepping through
dnsid-conformance --base-url http://localhost:8080 --format dnsid-pretty,dnsid-markdown:report.md
dnsid-conformance --definitions                                    # the sentences the feature files may use
```

Suites are positional, in the order to run them. The other flags are godog's: `--format`, `--tags`, `--no-colors`, `--stop-on-failure`, `--concurrency`, `--random`. The exit code is 0 when every scenario passed, 1 when one failed, and 2 when the flags or suites cannot be used.

`--format` takes `dnsid-pretty` (the default), `dnsid-markdown`, or godog's `pretty`, `progress`, `cucumber`, `events` and `junit`. `name:file` sends a format to a file, and a comma runs several at once. `dnsid-pretty` prints one line per scenario under its suite and feature, the scenarios that did not pass, and a one-line tally, coloured unless `--no-colors`. godog's `pretty` prints every step. `dnsid-markdown` writes a tally, the scenarios that did not pass, then one table per suite with a scenario per row and the step that stopped it.

CI runs every suite against the built image once per profile through `scripts/conformance-image.sh`, which waits for `/health` first, and posts the Markdown report on the pull request: the local profile, the sqlite store on a file, and the compose stack with the `zonefile` provider and CoreDNS beside it.

## Step through a run

`--tui` runs the same scenarios but pauses before each step until you advance it, and shows what the step sent, what the registry answered, and what the registry's own surface reports in between.

```
dnsid-conformance --base-url http://localhost:8080 --tui core
```

The `steps` pane lists every scenario of the run under its suite and feature with its steps, marked as they pass, fail or are skipped. After each step runs, the TUI reads the registry's state and keeps it with the step, whether or not the run paused there, and the pane's right-hand column shows the agent's status after that step, highlighted where it differs from the step before, so a status flip reads down the column. The agent is named in the column when it is not the one the previous step was read for. Beside it, the `exchanges` pane lists the requests the selected step sent and the `exchange` pane shows one of them in full: method, URL, the `Host` header when the request set one, headers and body either way, JSON indented. The `server state` pane takes their place on `v`. It shows the state after the step under the cursor, or the latest when the cursor is elsewhere, as when it follows the run. Each state is read through HTTP as the steps do: `/health`, `/version`, the current agent's status, the documents the status names under `publication_config` (`ku` on the agent's name, `ek` on the entity's, `su` and the `lr` checkpoint on the base URL), the record route and the signature route. It shows the canonical record with its tags (`v`, `gi`, `ku`, `ek`, `su`, `lr`) as dnsid-go parses them. Under it is the signed TXT record the signature route answered: its owner name, TTL, `sg`, and whether `sg` verifies against the key the `ek` document serves. `R` reads the current state again and keeps it with the last step that ran. The current agent is the one the last successful registration named.

| Key | Does |
|---|---|
| `n`, enter, space | run the step the runner is paused before |
| `s` | run to the first step of the next scenario |
| `c` | run to the end without pausing |
| `v` | show the server's state in place of the exchanges |
| `R` | read the server's state again; it is read after every step |
| tab, shift+tab | move between panes; `j`, `k`, page up and down, `g`, `G` move within one |
| `f` | follow the running step again after moving the cursor |
| `?` | the keys |
| `q` | leave; the run finishes without pausing |

The TUI changes nothing about what the run checks: the report in the chosen `--format` is printed after the screen closes, and the exit code is godog's, whatever was stepped through. `--concurrency` is 1 under `--tui`, since stepping is sequential, and the read after each step adds a few requests per step to the run. The TUI knows only what a client knows: it reads the server's state through the server's HTTP surface, so it runs against any registry the runner does.

## The runner plays the agent

The runner holds the agent's private key, generated with dnsid-go, and signs log entries and token assertions with it. For the `self-managed` suite it also hosts the agent's JWKS over HTTPS with a throwaway CA, which the target must be told to trust.

## Run a second implementation

Pass the implementation's base URL and, for the spec suite, an agent name it has published. Adopt suites in table order. A `spec` pass alone means the implementation is a conformant registry; the other suites measure SDK compatibility.
