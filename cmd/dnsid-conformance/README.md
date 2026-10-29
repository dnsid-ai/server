# dnsid-conformance

A black-box runner that checks whether a registry behaves as a DNSid registry. It is the acceptance gate for this server and the compatibility test for any other implementation. The design and the suite table are in [docs/conformance.md](../../docs/conformance.md); this file is about using the tool and extending it.

## How it works

The runner reaches the target the way a client does: over HTTP and DNS, with nothing shared with the server but dnsid-go. One package and this command make it up:

- `conformance` holds the feature files under `features/<suite>/`, embedded as `Features`; `Steps`, which binds their sentences to the code that plays the agent; `Target`, the client the steps reach the registry with, over HTTP and through a resolver; `RegisterAgent`, which registers and activates the agent the spec suite runs against when none is named; and the `dnsid-pretty` and `dnsid-markdown` report formats. It imports godog, dnsid-go, the transparency-dev formats library and the x/mod note package, and nothing else.
- `cmd/dnsid-conformance`, this directory, hands `Features` and `Steps` to [godog](https://github.com/cucumber/godog) with the target in the context, and exposes godog's flags as its own.
- `conformance/tui` is the `--tui` flag: it attaches to godog's scenario and step hooks to pause before each step, records every exchange through an `http.RoundTripper` on the `Target`, and reads the server's state through a `StateSource`, whose default is the server's own HTTP surface. The terminal library lives only there, so a program that imports `conformance` does not pull it in.

A depguard rule in `.golangci.yml` refuses an import of any other package of ours from under `conformance`, so a step cannot borrow a type from the server. That is what makes the runner a black-box test.

A run goes like this:

1. `--base-url` names the target's reference API and `--resolver` the nameserver the runner resolves through. The suites to run are positional, in the order given; none means every suite that has scenarios and that the flags reach, in table order: `spec` needs `--resolver`, the others `--base-url`. `--apex-zone` names a zone the target holds whose own name the apex scenario registers. Without it that scenario is skipped, since the runner cannot name a zone it was not told.
2. When the `spec` suite is to run, the runner resolves the agent's `_dnsid` record once, before anything else: the agent `--agent-fqdn` names, or, with `--base-url` and no name, one it registers and activates now through `RegisterAgent`. The record, or the error that stopped the lookup, goes on the `Target` for the spec Background.
3. godog runs every scenario in those suites' feature files, features in file-name order and scenarios in file order, unless `--tags` excludes it.
4. A scenario's steps run in order, the Background's first. The first step that does not pass ends the scenario.
5. godog prints the report in the chosen `--format` and the exit code says what happened.

A step definition returns `nil` when the step passed. It returns `godog.ErrSkip`, wrapped with the reason, when the target says it lacks what the step needs. Any other error means the target is wrong. When the target cannot be reached, the error says `target_unreachable`: the name did not resolve, nothing accepted the connection, or the target did not answer in time. A malformed answer is the target's behaviour and so a plain failure.

| Exit code | When |
|---|---|
| 0 | every scenario passed |
| 1 | a scenario failed |
| 2 | bad flags, a `--base-url` that is not an http or https origin, a `--resolver` that is not `host:port`, `--agent-fqdn` without `--resolver`, a suite the flags do not reach, an unknown suite, or a suite with no scenarios yet |

`scripts/conformance-image.sh` runs every suite against the image in CI, where the Conformance workflow posts the report as a comment on the pull request.

## Usage

```
dnsid-conformance --base-url http://localhost:8080                            # every reference suite that has scenarios
dnsid-conformance --base-url http://localhost:8080 --resolver 127.0.0.1:15353  # the spec suite too, for an agent the runner registers
dnsid-conformance --agent-fqdn agent.example.test --resolver 192.0.2.53:53    # the spec suite alone, for a published agent
dnsid-conformance --base-url http://localhost:8080 core                       # one suite
dnsid-conformance --base-url http://localhost:8080 --tags=@register           # one scenario
dnsid-conformance --base-url http://localhost:8080 --format dnsid-pretty,dnsid-markdown:report.md
dnsid-conformance --base-url http://localhost:8080 --tui core                 # step through, see each request and the server's state
dnsid-conformance --base-url http://localhost:8080 --resolver 127.0.0.1:15353 --tui  # and what the nameserver serves for the agent
dnsid-conformance --definitions                                               # the sentences a feature file may use
```

`--tui` pauses before each step until you advance it and shows the requests, the answers, the server's state and, with `--resolver`, the agent's DNS records as the nameserver serves them; [docs/conformance.md](../../docs/conformance.md#step-through-a-run) lists the keys. The report is printed when the screen closes and the exit code is the run's.

`--format` takes `dnsid-pretty` (the default: one line per scenario under its suite, coloured unless `--no-colors`), `dnsid-markdown` (the tally, the scenarios that did not pass, and a table per suite, which CI posts on a pull request), or godog's `pretty` (step by step), `progress`, `cucumber`, `events` and `junit`. `name:file` sends a format to a file, and a comma runs several at once. Run `dnsid-conformance -h` for every flag.

## Add a scenario

Scenarios live in `conformance/features/<suite>/`, one file per feature named after it. Each scenario carries a tag that names it. A Background brings the agent to the state the feature starts from, and a data table says what an answer must hold.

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

`Steps` binds each sentence to a method of `world`, the state one scenario's steps share. The step bodies are in `steps.go` and `record.go`, the spec suite's in `spec.go`, the log's in `tlog.go`, the ISSUANCE entry's in `issuance.go` and the list's in `list.go`. The code that plays the agent, its key and the request shapes, is in `agent.go`. Reuse a sentence that exists: `the registry answers (\d+) with:` checks any JSON answer against a table of field paths and literals, and the markers `<non-empty>`, `<normalised>` and `<as registered>` say what a literal cannot. A scenario that needs a registered agent starts from `Given it has registered a managed agent with that key`. `it registers the governance_id its status names as the domain` then asks for a second agent of the entity's name, which a registry refuses. `Given the runner was told a zone the registry holds` skips the scenario without `--apex-zone`, and `it registers a managed agent with that key named as that zone` registers that zone's own name, which the `<that zone>` marker checks an answer against. A scenario that reads the record starts from `Given it has learned the entity key its status names`, which keeps the key for the signature check, and `Given it has fetched the canonical record of that agent`. `the registry answers (\d+) with the records published for that agent` checks a signature answer as the records published under the agent's name, the signed TXT record and an address record if there is one, and keeps them for `the registry answers (\d+) with the same records as before`. `it fetches "<path>" under the log its status names` and `it posts to "<path>" under the log its status names` send a request to a path under the prefix `publication_config.log_ref` names, and `the answer allows GET alone` checks the `Allow` header of a 405. The list sentences read `GET /api/v1/agent`: `it reads the agent list a page at a time until it finds that agent` follows `next_cursor` from the first page until a page lists the registered agent, giving up after two hundred pages, and `that agent is listed with status (\S+)` checks the entry it found; `Given it has registered a second managed agent with a fresh key` gives the registry two agents to page, `it reads the agent list with limit (\d+)` and `it reads the agent list with the cursor "<cursor>"` read one page with that query, `the registry answers (\d+) with (\d+) agents? and a next_cursor` checks a page that is not the last and keeps its cursor for `it reads the next page of the agent list`, and `the registry answers (\d+) with agents other than the previous page's` checks the page it led to. Every page is checked as a list of entries carrying the fields of dnsid-go's `AgentListItem`. `dnsid-conformance --definitions` lists every sentence.

A spec feature starts from `Given the runner holds the agent's _dnsid record`, the Background that takes the record resolved before the run and parses it, and uses no sentence that touches `/api/v1`. `the runner fetches the (ku|ek|su) document the record names` is one method over `world.fetch` for the three documents; `the runner has learned the operational key the record names` keeps the `ku` key's thumbprint so `the registry answers 200 with a JWKS holding one entity key` can tell the entity key from it; `the registry answers 200 with a JWKS holding one operational key` and `the registry answers 200 with a status document in any state` are the core suite's document checks without the match against a registered key or a known state; and `the record validates for the agent and its signature verifies against the key the ek document serves` is the record check. `the runner fetches the policy document and the checkpoint the record's lr names` takes the log's prefix from `lr`, fetches `dnsid-policy` and `checkpoint` under it, and parses the policy with dnsid-go. `the checkpoint verifies under the policy` checks the signature, the origin, the witness quorum and the timestamp's freshness as dnsid-go does. `the runner reads the log's tiles and entry bundles the record's lr names` does the same and then reads the tiles through dnsid-go's scanner, and `they reproduce the checkpoint's root` is its verdict. `the runner reads the log the record's lr names` reads the agent's entries with their inclusion proofs through the scanner and fetches the `ku` and `ek` documents, and `it holds an ISSUANCE entry for the agent whose keys are the ones the record's ku and ek documents serve, with an inclusion proof the policy accepts` is the check.

The `tlog-write` suite plays the agent through its ISSUANCE entry the way dnsid-go's client does. `it asks the registry to prepare its ISSUANCE entry` posts the prepare route with no `Idempotency-Key`, after reading the status for the published log reference; `the registry answers (\d+) with a prepared entry bound to the record's log reference` parses the answer with dnsid-go under the log reference its `lr` names and keeps it, and `Given it has asked the registry to prepare its ISSUANCE entry` is both. `it countersigns the entry and submits it` signs with the operational key and posts the events route; the variant `with its timestamp changed` sends the refused shape, `it submits the same entry again` replays, and `it submits an entry it prepared itself` builds one from the published log reference and the entity key document without asking the registry. `the registry answers (\d+) with the entry accepted` reads the submission result, and `with the same result as before` compares it with the last; `the stream its status names holds exactly one ISSUANCE entry for that agent` reads that stream through the log's read surface as `log-issuance-entry` does, so a second submit that appended the entry again fails; `Given it has activated that agent through its ISSUANCE entry` runs the whole flow, which the core suite's `status-service-active` scenario starts from.

The core suite's `agent-revoke` feature revokes and cancels the agent through the reference API. `it revokes that agent with the reason "…"` posts the revoke route with the agent's id, and the variant `and the agent_id "…"` names another; `it cancels that agent` posts the cancel route with no body; `Given it has revoked that agent with the reason "…"` and `Given it has cancelled that agent` expect 200 and keep the answer, which `the registry answers (\d+) with the same lifecycle answer as before` compares field for field. `the runner reads the stream its status names` reads the agent's history in the stream through dnsid-go's client, which verifies each entry's inclusion proof, its signatures and the chain from the ISSUANCE; `it holds a REVOCATION entry for the agent after its ISSUANCE, …` then wants exactly ISSUANCE and REVOCATION with the reason given, and `the stream its status names holds no entry for that agent` and `… holds exactly one REVOCATION entry …` read it again. `the registry answers (\d+) with a tombstone naming the reason …` checks the operational key document of a revoked agent, `… a status document in state REVOKED for the reason …` the `su` document, and `the answer may be cached for (\d+) seconds` its `Cache-Control`. A table row's value `<absent>` wants the field missing.

The lifecycle suite's `agent-retirement` feature retires the agent through the reference API. `it retires that agent` posts the retire route with the agent's id, and the variant `with the agent_id "…"` names another; `Given it has retired that agent` expects 200 and keeps the answer for `the same lifecycle answer as before`. After the core suite's `the runner reads the stream its status names`, `it holds a RETIREMENT entry …` wants exactly ISSUANCE and RETIREMENT with no reason, and `the stream its status names holds exactly one RETIREMENT entry for that agent` reads the stream again and counts its RETIREMENT entries. Its other sentences come from the core suite: the status, the operational key document, the `su` document and its cache, and the refusals.

A behaviour with many cases is a Scenario Outline over an Examples table whose first column names the case, which the reports append to the tag. A request the runner sends as it is, rather than builds, is a file under `conformance/testdata/requests`, posted by `it registers with the payload "<file>"` and described in `conformance/testdata/README.md`. A spelling of an agent's host is a placeholder for `it fetches the operational key document its status names on the host "<host>"`: `{name}` is the host the status names, `{NAME}` the same in upper case and `{zone}` the zone it is under.

Then:

1. Put the feature file under the suite's directory. That is the whole registration: `Features` embeds every file there.
2. Keep the scenario's tag and the step texts stable after they have appeared in a report; `--tags` keys on the tag and the report names the step.
3. For a new sentence, add a `world` method and bind it in `Steps`. Return `godog.ErrSkip` wrapped with the registry's code, such as `self_managed_disabled`, when the target reports it lacks the feature. Reserve a failure for behaviour the target got wrong.
4. Test it next to the feature against an `httptest` stub of the target: a passing shape, each failing shape, and the skip. Run the suite with `--tags` through godog as `conformance_test.go` does and check the report. Then run it against `dnsid-server serve` and watch it fail before implementing the server side, as `docs/implementation-plan.md` asks.

`Target` offers `Get`, `Post`, `Fetch`, `Do`, `ResolveRecord`, `Transport`, `RoundTripper` and `NetResolver`, and a step reaches it with `conformance.TargetFrom(ctx)`. `Get`, `Post` and `Fetch` return the status, the response headers and the body, since a document's `Content-Type` is part of what a scenario checks. `Post` sends the bytes it is given, so a step can send a body that is not JSON. `Fetch` takes a URL the registry published, such as an agent's operational key URL, and is the one place that decides how its host is reached: with `--resolver` and no `--base-url` it resolves the host through the resolver and dials that address with the URL's scheme; with `--base-url` it sends the request there with the URL's host in the `Host` header. `ResolveRecord` resolves an agent's `_dnsid` record through the resolver, asking again until its context ends for a record that is not there yet, and the command keeps the result on `Target.Record` for the spec Background. `Transport` is what the default client sends through, which the TUI's recorder wraps so the resolver still applies, and `NetResolver` is the `net.Resolver` behind `Transport` and `ResolveRecord`, which the TUI reads the agent's records through. `RoundTripper` is for a client that fetches published URLs itself, such as dnsid-go's log scanner, and does what `Fetch` does in both modes. It sends through the TUI's recorder when there is one, so a dnsid-go verification that a step runs reaches the registry the same way as every other request. Every step that reads a published document goes through `world.fetch`; the step `it fetches the operational key document its status names` hands it `publication_config.ku_url` from the agent's status, `it fetches the status document its status names` hands it `publication_config.status_url`, and `the runner fetches the (ku|ek|su) document the record names` hands it the record's tag. Add a helper there when a second feature needs the same request shape; transport errors must keep being named `target_unreachable`. Anything that plays the agent belongs beside it: key generation, log entry signing, and record parsing with dnsid-go.
