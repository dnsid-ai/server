# Server conformance

`dnsid-conformance` is a black-box runner that exercises a registry over HTTP and DNS and reports whether it behaves as a DNSid registry. It is the acceptance gate for this server and the compatibility test for any other implementation. It imports no server code but `crypto`, the hashes and checks the protocol defines. The scenarios are Gherkin feature files run under [godog](https://github.com/cucumber/godog) (ADR 0004), so you can read what the runner checks without reading Go. The runner's flags, formats and exit codes are godog's.

## Two kinds of behaviour

- **Spec suite.** What the IETF draft and the C2SP log extension require of a registry. The runner reaches it the way a relying party does: resolve the agent's `_dnsid` TXT record, parse it with dnsid-go, and follow the `ku`, `ek`, `su` and `lr` URLs. It needs an agent name and a resolver, nothing else.
- **Reference suites.** The HTTP API this server defines for registering and operating agents. A second implementation adopts them for compatibility with the DNSid SDKs, not because the protocol demands them.

## Suites

Every scenario belongs to exactly one suite, the directory its feature file is in under `conformance/features`. A target adopts suites in this order.

| Suite | Covers | Needs |
|---|---|---|
| `spec` | TXT record, operational key, entity key, status service, log checkpoint and tiles, the ISSUANCE entry in the record's stream | `--resolver`, and `--agent-fqdn` or `--base-url` |
| `core` | health, version and the served contract, metrics behind the authenticator, register, the entity's name refused, a live agent's name taken and a cancelled or revoked one's registered again, an agent at a zone apex (with `--apex-zone`, skipped otherwise), status, operational key on the agent's name, entity key, status service for a provisioning, an active and a revoked agent, how the log's read surface refuses a path it does not serve and any method but GET, revoke and cancel (the status, the key document's tombstone, the REVOCATION entry after the ISSUANCE in the stream, the replay, the refusals, a revoke refused before anything is submitted, a cancel deleting the registration, and a cancel refused once the ISSUANCE is submitted), list | `--base-url` |
| `auth` | the `token` authenticator: a request with no credential or another token refused with `401` `unauthorized` and `WWW-Authenticate: Bearer`, and the user and admin tokens reaching `/v2`, and `/metrics` refused without a credential (every scenario skipped without `--token`, the admin one without `--admin-token`); later the admin and user roles and reject | `--base-url`, `--token` and `--admin-token` |
| `lifecycle` | retire (the status, the key still served, the `su` document, the RETIREMENT entry after the ISSUANCE in the stream, the replay, revoke and cancel refused afterwards, the refusals, and the name registered again); key rotation with dnsid-go's managed rotation (prepared, signed with both keys and submitted, held as queued with the old key active, resumed once the status shows the KEY_ROTATION as the chain head and logged naming the new key as `key_id`, then `ku` serving the new key alone, a signature by it verifying, the `su` document ACTIVE, and dnsid-go verifying the history as the ISSUANCE then the KEY_ROTATION to that key, with fresh signed TXT, document and log evidence checked before activation, after waiting up to ten seconds for the nameserver to serve the record; evidence that fails verification fails the scenario); key algorithms (an agent registered with an ES256 key, rotated through the events route to an Ed25519 key and then to another ES256 key, each rotation signed by both keys, and dnsid-go verifying the agent after each step with exactly the key the runner holds) | `--base-url`; managed key rotation and key algorithms also need `--resolver`, and off loopback an HTTPS `--base-url` and `--token`, since dnsid-go calls `/v2` only so |
| `oidc` | discovery, token exchange | `--base-url` |
| `tlog-write` | the ISSUANCE entry: prepared by the registry at the registration and timestamped then, carried by the registration's answer, countersigned and submitted by the agent, acknowledged as queued, then logged, which makes the agent active; the status route polled until its `chain_head` is the ISSUANCE, which names the entry's index and final event reference in the stream, and the same bytes answering the same index; the prepare route answering the same entry until the ISSUANCE is in the log and 409 `wrong_state` after, the replay of the submit, with the stream holding the entry once; an entry whose timestamp changed after it was signed, one the agent built itself and an earlier registration's of the name refused; the KEY_ROTATION entry prepared for an active agent, chained to its ISSUANCE, naming the current key and carrying the new one, with no signature, the status, the `ku` document and the stream unchanged by it, and the prepare refused for an agent not active, a previous key not current, and a new key that is the current one or that registration would refuse; the KEY_ROTATION signed with both keys and submitted, acknowledged as queued, then the status route polled until its `chain_head` is the rotation, naming its event ID, with the agent still active, the stream holding the ISSUANCE then the rotation's exact bytes, and `ku` serving the new key alone; the same bytes answering 200 logged, and 409 `wrong_state` once a REVOCATION is the head; and the rotation refused when signed with the previous key alone, when `prev_op` is another key's, when timestamped before the ISSUANCE or in the future, when not in canonical form, after the agent was revoked, after another rotation took effect, and for an unknown name | `--base-url` |
| `self-managed` | the lifecycle of an agent whose owner is the only holder of its entity key | `--base-url`, the runner plays the owner |

The `spec` suite starts from the agent's `_dnsid` record. Before the run the runner resolves `_dnsid.<agent>` once through `--resolver`, waiting up to ten seconds for a record that is not there yet, and each spec scenario's Background picks the record up and follows the URLs in it: `ku`, `ek` and `su` for the documents, and `lr` for the log. The log scenarios take the log's prefix from `lr` and fetch the policy document at `<prefix>/dnsid-policy` and the checkpoint at `<prefix>/checkpoint`. They accept the checkpoint the way dnsid-go does: signed by the log key the policy names, under the origin the prefix derives, and cosigned by the witnesses its quorum needs with a timestamp that is not ahead of the runner's clock and not older than ten minutes. The tiles scenario then reads, through dnsid-go's own scanner, every entry bundle and level-zero tile the checkpoint's size implies, and checks that they rebuild the root the checkpoint signs. An empty log has no tiles, so the scenario proves the empty tree. The runner reads `lr` as dnsid-go does, the full reference `c2sp-tlog:<scope>:<prefix>#<stream>`, and fails a record whose `lr` is anything else. The issuance scenario reads the agent's entries through the same scanner, which proves each against the checkpoint, and expects exactly one ISSUANCE entry in the record's stream, signed by both the keys it carries, which must be the ones the `ku` and `ek` documents serve, under the record's `gi`, with an inclusion proof the policy accepts. The agent is the one `--agent-fqdn` names, which is expected to be active already. With `--base-url` and no `--agent-fqdn` the runner registers an agent through the reference API first, activates it through its ISSUANCE entry, and runs the spec suite for it, which is how this server hands an agent over. That registration is the runner's setup, not a scenario: the spec feature files use no sentence that touches `/v2`, so a `spec` pass holds for a registry that has no reference API at all. A lookup the resolver does not answer fails the Background as `target_unreachable`; a name with no record, two records, or one dnsid-go does not parse fails it as the registry's fault.

How the runner fetches a document named by URL depends on the suite and the flags. With `--resolver`, the `spec` suite fetches every URL where it points: it resolves the URL's host through the resolver and dials that address with the URL's scheme, verifying the certificate against the system's roots and those in the file `SSL_CERT_FILE` names, as a relying party does against a deployment with TLS at its ingress. The runner reads that file itself, since Go ignores the variable on macOS. A deployment with nothing serving TLS on the record's hosts fails every spec scenario as `target_unreachable`. The other suites send such a request to the base URL with the URL's host in the `Host` header, which is what the registry routes on; the feature file reads as if the runner had fetched the URL. They do so because they read agents that are not ACTIVE, whose names the certificate manager holds no certificate for (see [Caddy in front of the server](../deploy/caddy/README.md)). The `core` suite reads an agent's documents on the agent's own name and the entity key on the entity's, as the status reports them, and the `spec` suite reads them as the record names them. The log's tiles are fetched by dnsid-go's scanner through a transport the runner gives it, which reaches the log the same way the suite fetches documents.

## Scenarios

A scenario is one behaviour of a registry, written in Gherkin in a feature file under `conformance/features/<suite>/`, one file per feature such as `agent-register`. The feature file is the list of what a registry promises. The `conformance` package binds each sentence to the code that plays the agent; `cmd/dnsid-conformance` hands the files and the bindings to godog.

Scenarios are independent. A Background brings the agent to the state the feature starts from, and each scenario registers its own agent, so none depends on another having run. Each scenario carries a tag that names it, such as `@register`, which `--tags` selects (`--tags=@register`) or excludes (`--tags=~@register`). Within a suite, features run in file-name order and scenarios in file order.

A Scenario Outline runs once per row of its Examples table, whose first column names the case; the reports name a row by the tag and that cell, as `register-malformed: a private key`. The malformed registrations are a corpus under `conformance/testdata/requests`, one file per request, which the runner posts exactly as the file holds it. `conformance/testdata/README.md` describes each file and the outline says what each must get.

## Outcomes

A scenario passes, fails at the first step that does not pass, or is skipped; the outcomes are godog's. A failed step's error names the request and what came back: `POST /v2/agent returned HTTP 200 with no error code in the body, want 201`. When the runner cannot reach the target at all, the error says `target_unreachable` and carries the dial error. A reader can tell a target that is down from one that is wrong.

A scenario is skipped when the run lacks something it needs, such as a `--token`, an `--apex-zone`, or for managed key rotation off loopback an HTTPS `--base-url`. The `dnsid-pretty` and `dnsid-markdown` reports list it as SKIPPED; godog's own formats count it as passed and show the skipped steps in the steps tally.

Undefined, pending and ambiguous steps fail the run (`--strict` is on). They are faults in the runner, not in the target. With `--stop-on-failure`, the scenarios after the first failure are listed as NOT RUN.

## Invocation

```
dnsid-conformance --base-url http://localhost:8080                            # every reference suite that has scenarios
SSL_CERT_FILE=bin/caddy-root.crt dnsid-conformance --base-url https://127.0.0.1 --resolver 127.0.0.1:15353  # the spec suite too, for an agent the runner registers
dnsid-conformance --agent-fqdn agent.example.test --resolver 192.0.2.53:53    # the spec suite alone, for an agent the registry has published
SSL_CERT_FILE=bin/caddy-root.crt dnsid-conformance --base-url https://127.0.0.1 --resolver 127.0.0.1:15353 core spec   # these suites, in this order
dnsid-conformance --base-url http://localhost:8080 --tags=@register
dnsid-conformance --base-url http://localhost:8080 --apex-zone apex.example.test  # the apex scenario too
make up CONFORMANCE=1                                                         # the compose stack, then every suite with the apex scenario
make up CONFORMANCE=1 TUI=1                                                   # the same, stepping through
dnsid-conformance --base-url http://localhost:8080 --format dnsid-pretty,dnsid-markdown:report.md
dnsid-conformance --definitions                                               # the sentences the feature files may use
```

The `--resolver` lines with a base URL run against the compose stack after `make up`, trusting the Caddy root that `docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt bin/caddy-root.crt` copies out; see [Serve the zones locally](configuration.md#serve-the-zones-locally).

Suites are positional, in the order to run them. With none named, every suite that has scenarios and that the flags reach runs, in table order: the `spec` suite needs `--resolver`, the others `--base-url`. Naming a suite the flags do not reach is a usage error naming the flag. `--agent-fqdn` needs `--resolver` to look the record up through, and `--resolver` needs an agent to look up or a base URL to register one through. The other flags are godog's: `--format`, `--tags`, `--no-colors`, `--stop-on-failure`, `--concurrency`, `--random`. The exit code is 0 when every scenario passed, 1 when one failed, and 2 when the flags or suites cannot be used.

`--format` takes `dnsid-pretty` (the default), `dnsid-markdown`, or godog's `pretty`, `progress`, `cucumber`, `events` and `junit`. `name:file` sends a format to a file, and a comma runs several at once. `dnsid-pretty` prints one line per scenario under its suite and feature, the scenarios that did not pass, and a one-line tally, coloured unless `--no-colors`. godog's `pretty` prints every step. `dnsid-markdown` writes a tally, a table of the scenarios that did not pass with the step that stopped each and its detail (left out when every scenario passed), then one table per suite with a scenario per row under a heading of the suite's counts, such as `core: 36/36 passed` or `spec: 6/7 passed, 1 failed`.

CI builds the server on the runner with a cached Go build and copies it into the `Dockerfile`'s runtime stage (`make image-prebuilt`), so the image differs from the shipped one only in where the binary was compiled. CI runs every suite against that image once per profile through `scripts/conformance-image.sh`, which waits for `/health` first, and comments on the pull request: the local profile, the sqlite store on a file, the postgres store on the job's Postgres service, and two Compose profiles (local and remote logs) with the `zonefile` provider, CoreDNS and Caddy beside the server. The first three publish into the memory provider, which no resolver serves, so they run the reference suites with SDK-managed key rotation skipped. The compose stack runs every suite over HTTPS, so that scenario and the spec suite run as well. Caddy, on the reference Caddyfile with its own CA, is the base URL, the runner trusts its root through `SSL_CERT_FILE`, and CoreDNS is the runner's resolver. The spec suite then runs twice more: for an agent under `apex.example.test`, a zone the Caddyfile never names, and for one two labels under the zone. Last, the script checks that both of Caddy's public sites, the API's and the on-demand one, refuse the ask route for an ACTIVE agent the server says yes to. Each of these checks adds a `PASS` or `FAIL` line under "Checks outside the suites" at the end of the report. `scripts/conformance-comment.sh` writes the comment: a reviewer sees one folded section per profile, whose summary is its outcome, such as `Profile local: PASS, 36 scenarios: 36 passed, 0 failed, 0 skipped`, and whose body is the profile's whole Markdown report, headed by a sentence or two on the profile's setup and what it leaves untested. A section is open only when the profile did not pass (a scenario failed or was not run, a check outside the suites failed, or there is no report), so its failing scenarios are in view. The job summary carries every profile's full report. The Image workflow builds the shipped image itself on every push to `main`.

The remote profile builds the tlog revision pinned in the workflow. Its private checkout requires a `TLOG_READ_TOKEN` secret with read-only Contents access; fork pull requests skip it. Each run removes its containers and volumes on exit. To run locally from a checkout without `dev/remote-tlog/state/`:

```sh
make image-prebuilt
DNSID_CONFORMANCE_REMOTE_TLOG=1 scripts/conformance-image.sh dnsid-server:dev
```

The tlog checkout defaults to `../tlog`; override it with `DNSID_TLOG_SOURCE`.

## Step through a run

`--tui` runs the same scenarios but pauses before each step until you advance it, and shows what the step sent, what the registry answered, and what the registry's own surface reports in between.

```
dnsid-conformance --base-url http://localhost:8080 --tui core
SSL_CERT_FILE=bin/caddy-root.crt dnsid-conformance --base-url https://127.0.0.1 --resolver 127.0.0.1:15353 --tui   # with the DNS records tab
```

The `steps` pane lists every scenario of the run under its suite and feature with its steps, marked as they pass, fail or are skipped. After each step runs, the TUI reads the registry's state and keeps it with the step, whether or not the run paused there, and the pane's right-hand column shows the agent's state after that step, highlighted where it differs from the step before, so a state change reads down the column. The agent is named in the column when it is not the one the previous step was read for. The right-hand side is four tabs, which the left and right arrows switch: `exchanges`, `server state`, `DNS records` and `tlog`. The `exchanges` tab lists the requests the selected step sent and shows one of them in full: method, URL, the `Host` header when the request set one, headers and body either way, JSON indented. The `server state` tab shows the state after the step under the cursor, or the latest when the cursor is elsewhere, as when it follows the run. Each state is read through HTTP as the steps do: `/health`, `/version`, the current agent's status, the documents the status names under `record` (`ku` on the agent's name, `ek` on the entity's, `su` and the `lr` checkpoint on the base URL). The `DNS records` tab shows what the `--resolver` serves for the current agent, read at the same moment as the state: the `_dnsid.<fqdn>` TXT record and the A, AAAA and CNAME records at `<fqdn>`. Each is shown as served, or as "no record" when the resolver answered with none, which is what NXDOMAIN and an empty answer both look like to the runner. A record a nameserver has not loaded yet shows as "no record" until `R` reads again. Without `--resolver` the tab says so and shows nothing else; the local profile's memory provider publishes nowhere a resolver can see, so the tab needs the compose stack or another nameserver that serves the zone. The `tlog` tab shows the log the agent's status names under `record.lr`, read at the same moment as the state: the checkpoint with its witnesses and whether dnsid-go accepts it, the current agent's entries in log order with the state each leaves, then every entry newest first. Each entry is replayed with dnsid-go as `explore` replays it, so a refused entry is marked with the reason, and an entry that was not in the log at the step before is marked new, so the entries a step wrote stand out. Tab moves into the list, where `j`, `k`, the arrows, page up and down, `g` and `G` pick an entry. The pane under the list decodes the picked entry: whether its replay applied, its event ID, each member by name, and last the entry as logged. It shows `ts` as a time, each key as its type and `kid`, and each signature as its signer and `kid`. Until you pick one, the pane shows the agent's latest entry, so it follows the run; a picked entry stays picked as steps add entries. Before an agent is registered there is no log reference to read, and the tab says so. When the status names no log, as after a cancel deletes the agent, the tab reads the last log a status named. `R` reads the current state again and keeps it with the last step that ran. The current agent is the one the last successful registration named.

| Key | Does |
|---|---|
| `n`, enter, space | run the step the runner is paused before |
| `s` | run to the first step of the next scenario |
| `c` | run to the end without pausing |
| left, right | switch the right-hand tab: exchanges, server state, DNS records, tlog |
| `R` | read the server's state again; it is read after every step |
| tab, shift+tab | move between panes; `j`, `k`, up, down, page up and down, `g`, `G` move within one, and pick an entry in the tlog list |
| `f` | follow the running step again after moving the cursor |
| `?` | the keys |
| `q` | leave; the run finishes without pausing |

The TUI changes nothing about what the run checks: the report in the chosen `--format` is printed after the screen closes, and the exit code is godog's, whatever was stepped through. `--concurrency` is 1 under `--tui`, since stepping is sequential, and the read after each step adds a few requests per step to the run, among them a read of the whole log, whose entries it replays. The TUI knows only what a client knows: it reads the server's state through the server's HTTP surface, so it runs against any registry the runner does.

## Explore the log

`dnsid-conformance explore` browses the registry's transparency log at the terminal, as a relying party reads it, and is no part of the acceptance gate.

```
dnsid-conformance explore --base-url http://localhost:8080
dnsid-conformance explore --base-url http://localhost:8080 --agent-fqdn agent.example.test   # starts filtered to one agent
dnsid-conformance explore --resolver 192.0.2.53:53 --log-ref 'c2sp-tlog:public:https://log.example/tlog#stream'
```

The reference API names a log only through an agent, so without `--log-ref` the explorer reads it from the status of `--agent-fqdn`, or of the first agent the list route returns. It fetches the policy document and the checkpoint under the log's prefix, then every entry the checkpoint covers through dnsid-go's scanner, which refuses a checkpoint short of its witness quorum and a log whose tiles do not reproduce the checkpoint's root. The `checkpoint` pane shows the origin, size, root, the witness cosignatures against the policy's quorum, and whether dnsid-go would accept the checkpoint. A checkpoint that dnsid-go would refuse only for its age is still read, with the reason shown.

The entry list is newest first. Each entry is replayed after the earlier entries of its stream with dnsid-go's `CheckAppend`, which checks its signatures and its place in the chain. A mark beside the entry says whether it applied, and the `entry` pane shows the state it leaves or why it was refused. An entry that does not apply is left out of its stream's history, as a relying party skips it.

| Key | Does |
|---|---|
| `j`, `k`, up, down, page up and down, `g`, `G` | move through the entries, or scroll the entry after tab |
| `/` | filter by FQDN, entry type or stream ID; enter keeps the filter, escape clears it |
| `a`, `s` | filter to the selected entry's agent, or its stream |
| escape | clear the filter |
| tab | move between the list and the entry |
| `r` | read the log again |
| `?` | the keys |
| `q` | leave |

## The runner plays the agent

The runner holds the agent's private key, generated with dnsid-go, and signs log entries and token assertions with it. For the `self-managed` suite it also plays the owner: it holds the entity key and signs the record and the agent's log entries with it. How the target learns that key is decided with slice 13.

## Run a second implementation

Pass a resolver that serves the implementation's zones and an agent name it has published for the spec suite, and the implementation's base URL for the others. Adopt suites in table order. A `spec` pass alone means the implementation is a conformant registry; the other suites measure SDK compatibility.
