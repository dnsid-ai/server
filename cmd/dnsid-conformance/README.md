# dnsid-conformance

A black-box runner that checks whether a registry behaves as a DNSid registry. It is the acceptance gate for this server and the compatibility test for any other implementation. The design and the suite table are in [docs/conformance.md](../../docs/conformance.md); this file is about using the tool and extending it.

## How it works

The runner reaches the target the way a client does: over HTTP, with nothing shared with the server but dnsid-go. Two packages and this command make it up:

- `conformance` is the harness: `Scenario`, `Step`, `Target`, `Run`, `Report` and `List`. It needs only the standard library and knows no scenario.
- `conformance/scenarios` is the catalogue: every scenario, and `All()` to return them. It may use the harness and dnsid-go, nothing else.
- `cmd/dnsid-conformance`, this directory, is the integration point. It hands `scenarios.All()` to `conformance.Run` or `conformance.List` and turns the report into output and an exit code.

A depguard rule in `.golangci.yml` refuses an import of any other package of ours from under `conformance`, so a scenario cannot borrow a type from the server. That is what makes the runner a black-box test.

A run goes like this:

1. Flags, or `DNSID_CONFORMANCE_*` environment variables, choose a target and the suites to run. No `--suite` means every suite in table order.
2. For each chosen suite, every scenario in the catalogue (`scenarios.All`) that belongs to it runs in order, unless `--skip` names it.
3. A scenario's steps run in order. The first step that does not pass ends the scenario; its cleanup hook runs regardless.
4. The report is rendered in the chosen format to stdout, or to the file named by `--output`.
5. The exit code says what happened.

A step returns `nil` for PASS, a `conformance.PreconditionError` when the target lacks what the step needs or cannot be reached, and any other error when the target is wrong. "Cannot be reached" is narrow on purpose: the name did not resolve, nothing accepted the connection, or the target did not answer in time. A malformed answer is the target's behaviour and so a FAIL.

| Scenario status | Meaning |
|---|---|
| PASS | every step passed |
| FAIL | a step's assertion failed: the target is wrong |
| PRECONDITION | the target does not offer what the scenario needs, or could not be reached |
| SKIPPED | left out with `--skip` |

| Exit code | When |
|---|---|
| 0 | nothing failed |
| 1 | a scenario failed, with `--release` a `required` scenario did not PASS, or the report could not be written |
| 2 | the target was unreachable |
| 64 | bad flags, including a `--base-url` that is not an http or https origin, an unknown suite, format or `--skip` ID |
| 130 | interrupted |

Unreachable outranks the `--release` check so a caller waiting for a server to come up can retry on 2 and stop on 1. `scripts/conformance-image.sh` does exactly that in CI, where the Conformance workflow runs every suite against the built image twice, once on the memory store and once on the SQLite store with a volume at `/data`, and posts both Markdown reports as one comment on the pull request.

## Usage

```
dnsid-conformance --list                                       # what would run
dnsid-conformance --base-url http://localhost:8080 --suite core
dnsid-conformance --base-url http://localhost:8080 --release   # every suite, release rules
dnsid-conformance --base-url http://localhost:8080 --format markdown -o report.md
```

`--log-url` overrides the prefix of the registry's tiled log for the `spec` suite's `log-checkpoint` and `log-tiles` scenarios, which otherwise read it from the agent's record, or assume `<base-url>/log` when there is no agent; it must match the prefix the server was started with because the checkpoint's origin is derived from it.

The `tlog-write` suite's `tlog-issuance` plays the agent's half of the ISSUANCE the way dnsid-go's managed issuance does: it asks `POST .../tlog/issuance/prepare` for the entry, parses it with dnsid-go against the stream `publication_config.log_ref` names, countersigns it with the operational key and submits the exact bytes to `POST .../tlog/events`, then reads them back out of the log at the accepted index. The helpers in `tlog.go` are shared with `agent-lifecycle` and `agent-retirement`, which log the agent's ISSUANCE first and, after the revocation or retirement, read the stream back out of the log: exactly the ISSUANCE and the registry's entity-signed REVOCATION or RETIREMENT, which dnsid-go's scanning verifier, trusting the policy the log serves, must accept as the stream's last event. `key-rotation` (lifecycle) rotates the agent's key the way dnsid-go's managed rotation does: it asks `POST .../tlog/key-rotation/prepare` for the KEY_ROTATION naming the current key and carrying a new one, signs it with both keys through the SDK's verifying client (which reads the stream's current key from the log first), submits it, and checks the JWKS on the agent's name serves exactly the new key, the agent is still ACTIVE, the history records the rotation and the log holds the entry chained to the ISSUANCE.

`--api-key` (`DNSID_CONFORMANCE_API_KEY`) is sent as `Authorization: Bearer` on every request that does not set its own; the `auth` suite needs an admin key here and reports the `missing_api_key` precondition without one. A scenario that must act as another key, or as nobody, uses `Target.WithAPIKey`.

`--ca-file` (`DNSID_CONFORMANCE_CA_FILE`) names a PEM file of certificates to trust for the target's TLS beside the system's roots, such as the private CA `dnsid-devenv` generates; the runner then reaches an https base URL that a public CA never signed. The file is read at start and refused, as a usage error, when it holds no certificate.

The `spec` suite reads the agent's `_dnsid` record and follows the URLs in it, knowing nothing of `/api/v1`: `record-published` parses and checks the record, `ku-operational-key` and `ek-entity-key` follow `ku` and `ek` and verify `sg` with the entity key, `su-status` follows `su`, and `log-checkpoint`, `log-tiles` and `log-issuance-entry` follow `lr`, the last reading the agent's stream out of the entry bundles and checking its ISSUANCE binds the keys `ku` and `ek` serve, with both signatures verified by dnsid-go. `--agent-fqdn` names the agent and `--resolver` the nameserver (`host:port`) to read the record through, such as `dnsid-server serve --dns-listen`'s; without `--resolver` the system resolver is used. When `--agent-fqdn` is not given and `--base-url` is, the runner registers an agent through the reference API, answers its challenge and logs its ISSUANCE first (`scenarios.ProvisionAgent`, the core suite's agent code), which is how the core suite hands the spec suite an agent against this server; a registry without the reference API gets the `missing_agent_fqdn` precondition. `Target.AgentRecord` resolves the record once per run and the spec scenarios share it; documents the record names are fetched with `GetPublished`, which goes through `--base-url` with the URL's host as `Host` when there is one. `--log-url` overrides the log prefix the record names; without an agent it defaults to `<base-url>/log`.

```
dnsid-server serve --zone agents.example.test --bootstrap-admin-key <key> --dns-listen 127.0.0.1:1053
dnsid-conformance --base-url http://localhost:8080 --api-key <key> --resolver 127.0.0.1:1053 --release
```

The `self-managed` suite plays agents that host their own operational key: `self-managed-register` only registers, and needs nothing but `--base-url`; `self-managed-verify` serves the agents' JWKS over HTTPS and needs a host the registry under test can reach and trust. `--new-self-managed-ca` writes a throwaway CA (`ca.pem` and `ca-key.pem`) into `--self-managed-ca-dir` and exits; a run with `--self-managed-ca-dir` loads it, listens on `--self-managed-listen` (default `127.0.0.1:20443`) and registers agents below `--self-managed-domain` (default `self-managed.example.test`), signing the host's certificate for those names with the CA. Without a CA directory the hosting scenario reports the `missing_self_managed_host` precondition. The registry cannot resolve those names, so it must be told where the host is; against this server:

```
dnsid-conformance --self-managed-ca-dir /tmp/ca --new-self-managed-ca
dnsid-server serve --zone agents.example.test --bootstrap-admin-key <key> --allow-self-managed \
    --agent-ca-file /tmp/ca/ca.pem --self-managed-resolve self-managed.example.test=127.0.0.1:20443
dnsid-conformance --base-url http://localhost:8080 --api-key <key> --suite self-managed --self-managed-ca-dir /tmp/ca
```

Both scenarios are tagged `optional-feature`, not `required`: against a registry with the feature off they report the `self_managed_disabled` precondition, which `--release` does not fail on.

`--format` is `pretty` (the default, coloured when stdout is a terminal and `NO_COLOR` is unset), `json` or `markdown`. `--list` prints the scenarios of the chosen suites with their steps in the same formats and never contacts the target. Run `dnsid-conformance -h` for every flag.

Every suite but `spec` calls `/api/v1`, so against this server the runner needs an admin key: start the server with `dnsid-server serve --bootstrap-admin-key <key> --zone agents.example.test` and pass the same value as `--api-key`, or read the key a server started without the flag prints once. `--allow-insecure-anonymous` still works for a local run without any key. The `core` suite registers agents, reads each one's operational key JWKS on the agent's own name through `GetHosted`, and reads the entity key JWKS on the entity's name the same way to verify the record the registry signs (`identity-record`), so the target also needs a managed zone. The runner plays the agent with a key it generates through dnsid-go and picks a fresh name per run, so it can be run repeatedly against one server. `scripts/conformance-image.sh` generates a key per run and hands it to both sides, once per store profile, with the container's nameserver on a second port and the runner's `--resolver` pointed at it.

## Adding a scenario

Scenarios live in `conformance/scenarios`, one per file named after the scenario. A scenario is a constructor that returns a fresh `*conformance.Scenario`; steps share state through variables the constructor closes over, so each run starts clean.

```go
// agent_register.go
func agentRegister() *conformance.Scenario {
	var agent struct{ ID, Domain string } // the scenario's own view of the wire
	return &conformance.Scenario{
		ID:    "agent-register",
		Suite: conformance.SuiteCore,
		Tags:  []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{Name: "create", Run: func(ctx context.Context, t *conformance.Target) error {
				// POST /api/v1/agent through t, decode into agent, assert 201.
				return nil
			}},
			{Name: "status-provisioning", Run: func(ctx context.Context, t *conformance.Target) error {
				// GET the status by agent.Domain and assert the state.
				return nil
			}},
		},
		Cleanup: func(ctx context.Context, t *conformance.Target) error {
			// Remove what the scenario created. An error here fails the scenario.
			return nil
		},
	}
}
```

Then:

1. Add the constructor to the list in `conformance/scenarios/scenarios.go`. That is the whole registration; `--list` and the runner pick it up from there.
2. Pick the suite from `docs/conformance.md` and keep the ID and step names stable once they have appeared in a report; `--skip` and any front end key on them.
3. Set `SpecRef` to the draft section for a `spec` scenario and leave it empty otherwise. `TestCatalogue` enforces this and that IDs and step names are unique.
4. Tag it `required` when a release of this server must pass it on every store profile.
5. Return `Preconditionf(code, ...)` with a stable code, such as `self_managed_disabled`, when the target reports it lacks the feature. Reserve FAIL for behaviour the target got wrong.
6. Test it next to the scenario against an `httptest` stub of the target: a passing shape, each failing shape, and the precondition. Then run it against `dnsid-server serve` and watch it fail before implementing the server side, as `docs/implementation-plan.md` asks.

`Target.SelfManaged` is the host the self-managed suite serves agents on (`SelfManagedHost{Domain, Listener, CA}`), filled by the command from its flags; the harness's `NewSelfManagedCA`, `WriteSelfManagedCA` and `LoadSelfManagedCA` make and read the CA, and the scenario mints the host's certificate from it. `Target` offers `Get`, `GetJSON`, `GetURL` (for an absolute URL the target handed out, such as a `jwks_uri` or a log resource), `GetHosted` (for a document the registry serves on an agent's own name: dialled to the base URL, sent with the agent's name as `Host`, since the runner cannot resolve the name), `Do` and `WithAPIKey` (a copy that acts as another key, or as nobody). Add a helper there when a second scenario needs the same request shape; transport errors must keep turning into the `target_unreachable` precondition. Anything that plays the agent, such as key generation, challenge signing or record parsing with dnsid-go, belongs in `scenarios`, not in the harness, so the harness stays standard library only.
