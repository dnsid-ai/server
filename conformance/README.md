# Conformance runner

`dnsid-conformance` checks whether a registry behaves as a DNSid registry. It is a black-box test: it talks to the registry over HTTP and DNS the way an agent and a relying party do, and imports no server code but `crypto`, the hashes and checks the protocol defines. The checks are Gherkin scenarios run under [godog](https://github.com/cucumber/godog), so you can read what it checks without reading Go.

## How to run it

You need Go and a running registry. To try it against this server, start the compose stack, which runs the server beside CoreDNS and Caddy:

```
make up
```

Caddy serves every HTTPS host on `127.0.0.1:443` with certificates from its own CA, the server also answers on `127.0.0.1:8080`, and CoreDNS on `127.0.0.1:15353`. Set `DNSID_PORT` and `DNSID_DNS_PORT` to move the last two; Caddy's port cannot move, so one stack runs at a time. `make down`, with the same variables, stops the stack.

Then trust Caddy's root and run the runner from the repository root, or run `make up CONFORMANCE=1`, which does both. On macOS the root goes in the keychain instead, as [Serve the zones locally](../docs/configuration.md#serve-the-zones-locally) shows:

```
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt bin/caddy-root.crt
SSL_CERT_FILE=bin/caddy-root.crt go run ./cmd/dnsid-conformance --base-url https://127.0.0.1 --resolver 127.0.0.1:15353
```

![A run of the spec and tlog-write suites, every scenario passing](../docs/images/conformance/run.png)

Each scenario gets one line, grouped by suite and feature, and the run ends with a tally. A scenario that does not pass shows the step that stopped it and why:

```
spec
  su-status
    su-status  FAIL  the runner holds the agent's _dnsid record: no TXT record at _dnsid.nobody.example.test through 127.0.0.1:15353

0 passed, 1 failed, 0 skipped
```

The flags that matter:

| Flag | What it does |
|---|---|
| `--base-url` | Names the registry's HTTP API. The reference suites need it. |
| `--token` | The registry's token, which the runner sends as `Authorization: Bearer` on every request to `--base-url` and on no other host. A target running this server's `token` authenticator needs it; the `auth` suite's scenarios are skipped without it. |
| `--admin-token` | The registry's admin token, which only the scenarios that need admin send. They are skipped without it. |
| `--resolver` | Names a nameserver, as `host:port`, that serves the registry's zones. The spec suite needs it. |
| `--agent-fqdn` | Names the agent the spec suite checks. Without it, the runner registers one through `--base-url`. |
| `--zone` | Names a zone the registry holds, `test` unless given, under which the runner registers each agent at a random label. A registry whose zone differs refuses every registration without it. |
| `--apex-zone` | Names a zone the registry holds, which turns on the scenario that registers an agent at the zone's own name. |
| `--tui` | Pauses before each step and shows what it sent, what came back, and the registry's state. |
| `--tags` | Selects scenarios by tag, or leaves them out with `~`: `--tags=@register`, `--tags=~@apex`. |
| `--format` | Picks the report: `dnsid-pretty` (the default), `dnsid-markdown`, or one of godog's formats. `name:file` writes it to a file. |

Suites go at the end of the command, in the order to run them: `... core spec`. With none named, the runner runs every suite the flags reach. `go run ./cmd/dnsid-conformance -h` lists every flag.

The make target brings the stack up and runs every suite against it in one step. `TUI=1` steps through the run:

```
make up CONFORMANCE=1
make up CONFORMANCE=1 TUI=1
```

### Against another implementation

A registry that has only what the protocol requires, and none of this server's HTTP API, needs two flags. One names a nameserver that serves its zones, and the other names an agent to check:

```
go run ./cmd/dnsid-conformance --resolver 192.0.2.53:53 --agent-fqdn agent.example.com
```

That runs the spec suite alone. Add `--base-url` if the implementation also offers the reference API.

## What a run proves

Every scenario belongs to one suite. The `spec` suite is what the IETF draft and the C2SP log extension require. A pass there means the target is a conformant registry. The other suites cover the HTTP API this server defines for registering and operating agents. A second implementation adopts them so that the DNSid SDKs work against it, although the protocol does not require them.

[docs/conformance.md](../docs/conformance.md) lists the suites, what each covers and what it needs. It also describes how the runner reaches the target and the outcomes in full.

## Step through a run

`--tui` runs the same scenarios but pauses before each step. For each step it shows the requests sent and the registry's answers. It also shows the registry's state after the step: the agent's status, its record, and the signed TXT record. With `--resolver` it shows what the nameserver serves for the agent too. It reads all of this through the registry's public HTTP surface and DNS, so it works against any registry. Press `n` to run the next step, use the left and right arrows to switch tabs, press `c` to run to the end, and press `?` for the other keys.

![Stepping through the sign-record scenario: the registration request and answer, the server state, then the DNS records](../docs/images/conformance/tui.gif)

The report in the chosen `--format` prints when the screen closes, and the exit code is the same as without `--tui`.

## Reports

`dnsid-pretty` prints one line per scenario, as in the first screenshot. `dnsid-markdown` writes a tally, a table of the scenarios that did not pass with the step that stopped each, and a table per suite:

```
SSL_CERT_FILE=bin/caddy-root.crt go run ./cmd/dnsid-conformance --base-url https://127.0.0.1 --resolver 127.0.0.1:15353 \
  --format dnsid-pretty,dnsid-markdown:report.md
```

![The dnsid-markdown report of the same run, rendered](../docs/images/conformance/report.png)

In CI, this repository runs the suites once for each server profile and posts the Markdown reports as one comment on the pull request. Each profile gets a folded section, which opens when the profile did not pass. godog's own formats, such as `junit` and `cucumber`, also work for other CI systems.

## Read a scenario

The scenarios are in [`features/`](features), one directory per suite and one file per feature. This is the spec suite's check of the record:

```gherkin
Feature: record-published
  A registry publishes one signed _dnsid TXT record at _dnsid.<agent> for
  each agent. A relying party resolves it, parses it with dnsid-go, and
  verifies its signature against the entity key the record names in ek
  before it follows any URL in it.

  Background:
    Given the runner holds the agent's _dnsid record

  @record-published
  Scenario: the record is one signed TXT record naming the agent's documents
    When the runner fetches the ek document the record names
    Then the record validates for the agent and its signature verifies against the key the ek document serves
```

The tag, `@record-published`, is the name `--tags` selects and the reports use. Each scenario sets up its own agent, so you can run any one of them alone. `go run ./cmd/dnsid-conformance --definitions` lists every sentence a feature file may use. [cmd/dnsid-conformance/README.md](../cmd/dnsid-conformance/README.md) explains how to add a scenario.

## Outcomes and exit codes

| Outcome | Meaning |
|---|---|
| PASS | Every step passed. |
| FAIL | A step failed. The report names the step and what came back, for example `POST /v2/agent returned HTTP 200 with no error code in the body, want 201`. |
| SKIPPED | The run lacks something the scenario needs, such as `--token` or `--apex-zone`. There is no separate PRECONDITION status; a precondition shows up as a skip that says what is missing. |
| NOT RUN | `--stop-on-failure` stopped the run before this scenario. |

A failure whose error starts `target_unreachable` means the runner could not reach the target at all. That happens when the name did not resolve, nothing accepted the connection, or the target did not answer in time. Any other failure is a fault in the target.

| Exit code | When |
|---|---|
| 0 | every scenario passed |
| 1 | a scenario failed |
| 2 | the flags or suites cannot be used, such as `--agent-fqdn` without `--resolver` |

## Regenerate the images

[docs/images/conformance/capture.sh](../docs/images/conformance/capture.sh) recreates the images on this page from a real run against a `make up` stack. It needs kitty, ImageMagick, Chrome and an authenticated `gh`.
