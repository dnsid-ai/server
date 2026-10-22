# Server conformance

`dnsid-conformance` is a black-box runner that exercises a registry over HTTP and DNS and reports whether it behaves as a DNSid registry. It is the acceptance gate for this server and the compatibility test for any other implementation. It never imports server code. The scenarios are Gherkin feature files run under [godog](https://github.com/cucumber/godog) (ADR 0004), so what the runner checks can be read without reading Go, and the runner's flags, formats and exit codes are godog's.

## Two kinds of behaviour

- **Spec suite.** What the IETF draft and the C2SP log extension require of a registry. The runner reaches it the way a relying party does: resolve the agent's `_dnsid` TXT record, parse it with dnsid-go, and follow the `ku`, `ek`, `su` and `lr` URLs. It needs an agent name and a resolver, nothing else.
- **Reference suites.** The HTTP API this server defines for registering and operating agents. A second implementation adopts them for compatibility with the DNSid SDKs, not because the protocol demands them.

## Suites

Every scenario belongs to exactly one suite, the directory its feature file is in under `conformance/features`. A target adopts suites in this order.

| Suite | Covers | Needs |
|---|---|---|
| `spec` | TXT record, operational key, entity key, status service, log checkpoint and tiles | `--agent-fqdn`, `--resolver` |
| `core` | health, register, status, record, events, revoke, list | `--base-url` |
| `auth` | API keys, admin and member roles, reject | `--base-url`, an admin key |
| `lifecycle` | retire, key rotation | `--base-url` |
| `oidc` | discovery, token exchange | `--base-url` |
| `tlog-write` | issuance prepare and signed event submission | `--base-url` |
| `self-managed` | registration where the agent hosts its own keys | `--base-url`, the runner hosts the agent |

Against this server the `core` suite creates an agent and passes its name to the `spec` suite, so one invocation can run both.

## Scenarios

A scenario is one behaviour of a registry, written in Gherkin in a feature file under `conformance/features/<suite>/`, one file per feature such as `agent-register`. The feature file is the list of what a registry promises. The `conformance` package binds each sentence to the code that plays the agent; `cmd/dnsid-conformance` hands the files and the bindings to godog.

Scenarios are independent. A Background brings the agent to the state the feature starts from, and each scenario registers its own agent, so none depends on another having run. Each scenario carries a tag that names it, such as `@register`, which `--tags` selects (`--tags=@register`) or excludes (`--tags=~@register`). Within a suite, features run in file-name order and scenarios in file order.

## Outcomes

godog's: a scenario passes, fails at the first step that does not pass, or is skipped. A failed step's error names the request and what came back: `POST /api/v1/agent returned HTTP 200 with no error code in the body, want 201`. A target the runner could not reach at all fails with `target_unreachable` and the dial error, so a reader tells a target that is down from one that is wrong.

A target that does not offer what a scenario needs, which it says with a stable error code such as `self_managed_disabled`, skips the rest of that scenario rather than failing it. The `dnsid-pretty` and `dnsid-markdown` reports list it as SKIPPED; godog's own formats count it as passed and show the skipped steps in the steps tally.

Undefined, pending and ambiguous steps fail the run (`--strict` is on), since they are faults in the runner, not the target.

## Invocation

```
dnsid-conformance --base-url http://localhost:8080                 # every suite that has scenarios
dnsid-conformance --base-url http://localhost:8080 core spec       # these suites, in this order
dnsid-conformance --base-url http://localhost:8080 --tags=@register
dnsid-conformance --base-url http://localhost:8080 --format dnsid-pretty,dnsid-markdown:report.md
dnsid-conformance --definitions                                    # the sentences the feature files may use
```

Suites are positional, in the order to run them. The other flags are godog's: `--format`, `--tags`, `--no-colors`, `--stop-on-failure`, `--concurrency`, `--random`. `--format` is `dnsid-pretty` (the default), `dnsid-markdown`, or godog's `pretty`, `progress`, `cucumber`, `events` and `junit`; `name:file` sends one to a file and a comma runs several. Exit code 0 when every scenario passed, 1 when one failed, 2 when the flags or suites could not be used.

`dnsid-pretty` is one line per scenario under its suite and feature, the scenarios that did not pass, and a one-line tally, coloured unless `--no-colors`; godog's `pretty` is the step-by-step report. `dnsid-markdown` is a tally, the scenarios that did not pass, then one table per suite with a scenario per row and the step that stopped it. CI runs every suite against the built image once per store profile through `scripts/conformance-image.sh`, which waits for `/health` first, and posts the Markdown report on the pull request.

## The runner plays the agent

The runner holds the agent's private key, generated with dnsid-go, and signs log entries and token assertions with it. For the `self-managed` suite it also hosts the agent's JWKS over HTTPS with a throwaway CA, which the target must be told to trust.

## Running a second implementation

Pass the implementation's base URL and, for the spec suite, an agent name it has published. Adopt suites in table order. A `spec` pass alone means the implementation is a conformant registry; the other suites measure SDK compatibility.
