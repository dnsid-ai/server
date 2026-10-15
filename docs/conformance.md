# Server conformance

`dnsid-conformance` is a black-box runner that exercises a registry over HTTP and DNS and reports whether it behaves as a DNSid registry. It is the acceptance gate for this server and the compatibility test for any other implementation. It never imports server code.

## Two kinds of behaviour

- **Spec suite.** What the IETF draft and the C2SP log extension require of a registry. The runner reaches it the way a relying party does: resolve the agent's `_dnsid` TXT record, parse it with dnsid-go, and follow the `ku`, `ek`, `su` and `lr` URLs. It needs an agent name and a resolver, nothing else.
- **Reference suites.** The HTTP API this server defines for registering and operating agents. A second implementation adopts them for compatibility with the DNSid SDKs, not because the protocol demands them.

## Suites

Every scenario belongs to exactly one suite. A target adopts suites in this order.

| Suite | Covers | Needs |
|---|---|---|
| `spec` | TXT record, operational key, entity key, status service, log checkpoint, tiles and the ISSUANCE entry | `--agent-fqdn`, `--resolver`; `--base-url` when the documents on the agent's and the entity's names must be fetched through the registry's own address; `--log-url` overrides the log prefix the record names |
| `core` | health, register, challenge, status, operational key on the agent's name, record, events, revoke, list | `--base-url` |
| `auth` | API keys, admin and member roles, reject | `--base-url`, an admin key |
| `lifecycle` | retire, key rotation | `--base-url` |
| `oidc` | discovery, token exchange | `--base-url` |
| `tlog-write` | issuance prepare and signed event submission | `--base-url` |
| `self-managed` | registration where the agent hosts its own keys, and the registry's verification against the agent's host | `--base-url`; `--self-managed-ca-dir` and `--self-managed-listen` to host the agent, with the registry told to trust the CA and to reach the listener |

Against this server the `core` suite's agent code creates an agent and passes its name to the `spec` suite: when `--agent-fqdn` is not given and `--base-url` is, the runner registers an agent through the reference API, answers its challenge and logs its ISSUANCE through the `tlog-write` routes before the suites run, so one invocation runs both and the record's `lr` leads to a stream with an entry. A registry without the reference API gets the `missing_agent_fqdn` precondition on the spec scenarios that need an agent. The record is read through `--resolver` (the system resolver when absent) once per run and shared by the spec scenarios; the log scenarios take the log prefix from its `lr`, and `--log-url` overrides it.

The runner cannot resolve an agent's name and the registry may sit behind an ingress that terminates TLS for it, so a document the registry hosts on an agent's own name, such as the operational key JWKS, is fetched from `--base-url` with the `Host` header set to the agent's name: the request an ingress would forward. `Target.GetHosted` does this; the URL's scheme is checked but not followed.

## Scenarios

A scenario is Go code in the `conformance/scenarios` package: an ordered list of named steps sharing state, with a cleanup hook. The harness that runs it, in `conformance`, knows no scenario; `cmd/dnsid-conformance` hands the catalogue to the harness. Each scenario declares:

- `ID`, stable, used by `--skip` and in reports.
- `Suite`.
- `SpecRef`, the draft section for spec scenarios, empty otherwise.
- `Tags`, free-form, such as `required`, `security`, `edge-case`.

Step names are stable so a behaviour-driven front end can map onto them later.

## Statuses

- **PASS**: every step succeeded.
- **FAIL**: a step's assertion failed. The target is wrong.
- **PRECONDITION**: the target does not offer what the scenario needs, signalled by a stable error code such as `self_managed_disabled`, or the runner could not reach it. The scenario is reported, not counted as a failure.

There are no expected-failure markers. A target that needs a scenario left out for a while uses `--skip`; the report lists such a scenario as **SKIPPED** so a reviewer sees it was not run.

## The release set

Scenarios tagged `required` are the release set: the behaviour a release of this server must show on every store profile. The report lists required scenarios that did not PASS, whether they failed, reported PRECONDITION or were skipped, in their own section so a reviewer sees them first. With `--release` any such scenario fails the run. Without it the exit code reflects FAIL only, and the person reading the report decides.

## Invocation

```
dnsid-conformance --base-url http://localhost:8080 --suite core --suite spec
dnsid-conformance --base-url http://localhost:8080 --api-key ... --resolver 127.0.0.1:1053   # core registers an agent, spec reads its record
dnsid-conformance --base-url https://registry.example --agent-fqdn agent.example.test --resolver 127.0.0.1:1053 --suite spec
dnsid-conformance --base-url ... --api-key ... --suite auth --skip api-keys
dnsid-conformance --base-url ... --api-key ... --release
dnsid-conformance --base-url ... --format markdown --output report.md
```

Flags also come from `DNSID_CONFORMANCE_*` environment variables. Exit code 0 when nothing failed, 1 on any FAIL, 2 when the target was unreachable, 64 on bad flags, 130 when interrupted. Unreachable means the name did not resolve, nothing accepted the connection or the target did not answer in time; anything the target did answer with, however malformed, is its behaviour and so a FAIL.

## Reports

- JSON: `{generated_at, target, suites: [{name, scenarios: [{id, status, spec_ref, tags, precondition_code, steps: [{name, status, detail}]}]}]}`. Steps after the first that did not pass are not listed, since they did not run; `precondition_code` is present only on a PRECONDITION.
- Markdown: one table per suite, scenario per row, with the step that failed. The required scenarios that did not pass come first.

- Pretty: one line per scenario under its suite, then the tally, for a person at a terminal. Coloured when stdout is a terminal and `NO_COLOR` is unset.

`--format` picks one of `pretty` (the default), `json` or `markdown`. `--output FILE` (`-o`) writes it to a file instead of stdout.

`--list` prints the scenarios of the chosen suites with their suite, spec reference, tags and step names, in the same formats, and exits without touching the target.

## The runner plays the agent

The runner holds the agent's private key, generated with dnsid-go, and signs challenges, log entries and token assertions with it. For the `self-managed` suite it also hosts the agent's JWKS over HTTPS with a throwaway CA, which the target must be told to trust: `--new-self-managed-ca` writes the CA into `--self-managed-ca-dir` before the registry starts, the registry is started trusting its `ca.pem`, and the suite then serves the agents' keys on `--self-managed-listen` under names below `--self-managed-domain`. The registry cannot resolve those names, so it is also told where that listener is; `dnsid-server` takes `--self-managed-resolve <domain>=<host:port>` for exactly this, a test-only flag. The two scenarios are tagged `optional-feature`, not `required`: a registry with self-managed agents off reports `self_managed_disabled` as a precondition, and `--release` does not fail on it.

## Running a second implementation

Pass the implementation's base URL and, for the spec suite, an agent name it has published. Adopt suites in table order. A `spec` pass alone means the implementation is a conformant registry; the other suites measure SDK compatibility.
