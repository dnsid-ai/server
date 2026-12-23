# Implementation plan

How the Open DNSid Server gets built, one testable increment at a time.

Vocabulary is in [GLOSSARY.md](../GLOSSARY.md). The package map is [architecture.md](architecture.md). Which behaviour is spec-mandated and which is this server's own contract is in [surface.md](surface.md). The acceptance tool is described in [conformance.md](conformance.md). Decisions that would surprise a reader are in [adr/](adr/). The reasoning behind the overall shape is in [design.md](design.md).

## How to work this plan

1. Take the next unchecked step in the lowest unfinished slice.
2. Write or port its conformance scenario first, run it against the current server, and watch it fail.
3. Implement until the scenario passes and `make lint test` is green.
4. Open one pull request for the step. Tick the box in this file in the same pull request.

A step is done when its **done when** line is true. A slice is done when every scenario it names passes in CI against the memory store.

## Rules

- **Scenario first.** Every behaviour change lands with the conformance scenario or store test that proves it. The conformance runner is the only acceptance gate; unit tests support it.
- **A pull request is a testable event.** One step, one pull request, one to a few commits a human can review in a sitting. If a step grows, split it where something becomes testable, never by file count.
- **Spec surface is proven early.** The spec suite passes by the end of slice 4, except the log, which slice 5 adds.
- **Go shape.** Standard library `http.ServeMux`. Packages are created when a second file has nowhere to live, named for their domain, one level deep. Interfaces are defined where they are consumed. The reference contract's types, handler interface and routing are generated from `api/openapi.yaml` (ADR 0002); the spec surface is hand-written. The server is configured from one file with a `name` and an opaque `config` block per replaceable part, selecting its plugin (ADR 0003); `--listen` and `--config` are the only flags. `Store`, `DNSProvider` and `Authenticator` are interfaces from the start because two open implementations of each are planned. The workflow executor stays a concrete type until a second executor exists.
- **Status names.** The registry's states are the spec's: PENDING, PROVISIONING, VERIFYING, ACTIVE, RETIRED, REVOKED. The reference contract reports them as one `state`, deletes a registration cancelled before its ISSUANCE was submitted, and uses the specification's names throughout (ADR 0009).

## Slices

### Slice 1: Composition root and conformance runner

Scenarios: `server-health` (core).

- [x] **1.1 Conformance runner.** `conformance` package with `Scenario`, `Step`, `Suite`, `Result` and `Report`, metadata per scenario (ID, suite, spec reference, tags), statuses PASS, FAIL, PRECONDITION, and the `required` tag that `--release` enforces. `cmd/dnsid-conformance` takes `--base-url`, repeatable `--suite`, `--skip`, `--release`, `--format` and `--output`. First scenario `server-health`. Done when the runner passes against `dnsid-server serve` and the CI image job runs it instead of curl.
- [x] **1.2 `server` package.** `server.New(deps, opts...)` returns an `http.Handler` on a `ServeMux` with health and version, moved out of `cmd/dnsid-server` along with the JSON response helper; `cmd/dnsid-server` uses it. Done when the existing handler tests pass through `server.New`.
- [x] **1.3 `registry` skeleton.** `Agent` with the spec states and a transition table (`PENDING→PROVISIONING→VERIFYING→ACTIVE`, `ACTIVE→RETIRED`, any non-terminal `→REVOKED`, revocation reason codes). Table-driven tests for every allowed and refused transition. Done when the tests pass and no HTTP code exists yet.
- [x] **1.4 `Store` and the memory store.** `registry.Store` with only what slice 2 needs: create, get by FQDN, update, list, and `InTransaction`. A `storetest` package exports `Run(t, func() Store)` so every store passes the same suite. The store is the `sqlite` package on a pure-Go driver, schema applied on open; the memory store is that package opened at `:memory:`. Done when the SQLite store passes `storetest` at `:memory:` and on a file.
- [x] **1.5 OpenAPI document and generated handlers.** `api/openapi.yaml` describes the reference contract, seeded from the product's document filtered to the routes in surface.md. `oapi-codegen` in standard-library strict mode generates the types, the `StrictServerInterface`, its adapter and the mux registration into `server/generated`; `make generate` runs it and CI fails when the output is stale. Health and version move onto the interface; the spec surface stays hand-written; no client is generated (ADR 0002). Done when the existing handler tests pass through the generated routes and `make notices` is clean.
- [x] **1.6 testify.** Add `github.com/stretchr/testify` and convert the existing tests to `require` for preconditions and `assert` for checks, so `storetest.Run` and the conformance step helpers inherit one assertion style. Done when every test file uses it, `make lint test` is green and `make notices` is clean.
- [x] **1.7 Configuration file.** A `config` package loads the YAML file named by `--config` or `DNSID_CONFIG`: the server's own settings at the top level and a `name` plus uninterpreted `config` map for each replaceable part, selecting its plugin, with unknown top-level fields refused. `serve` builds each part from a table in `main` of plugin name to constructor that decodes the map into the implementation's exported `Config` struct; `--store` and `--data` go away and the sqlite entry takes a `path` defaulting to a file under `data`. With no file the local profile runs as before. The conformance workflow runs against a file per store profile. Done when `serve` with no file passes `server-health` on `:memory:`, `serve --config` with the sqlite block passes it on a file, an unknown `store.name` fails listing the known names, and `make notices` is clean.

### Slice 2: Register and read back

Scenarios: `agent-register` (core).

- [x] **2.1 Principals and anonymous auth.** `Principal` with a role, an `Authenticator` interface consumed by the server, the anonymous implementation selected by `auth: {name: anonymous}` in the configuration file, and a middleware that rejects every `/api/v1` request without a principal. Done when a request without that block gets 401 and with it reaches a stub handler.
- [x] **2.2 Create.** `POST /api/v1/agent` with the SDK's request shape, managed only (`managed: false` is refused with `self_managed_disabled` until slice 13). The operator configures one managed zone with `zone` and the accountable entity with `entity` in the configuration file, which defaults to the zone; the server assigns `<name>.<zone>` or accepts a caller name under it. The agent's operational key is parsed and checked, and the agent is stored in PROVISIONING with it in one insert. It stays there until the ISSUANCE entry of step 5.3 makes it ACTIVE. Done when `agent-register` passes: 201, id, domain, status.
- [x] **2.3 Status.** `GET /api/v1/agent/{fqdn}/status` with the SDK's `AgentDetail` shape minus fields this server does not have; the revocation fields present only when REVOKED. Done when the status steps of `agent-register` pass.
- [x] **2.4 Challenge, removed.** This step landed `POST /api/v1/agent/{fqdn}/challenge`, a nonce the agent signed to move from PROVISIONING to ACTIVE, and #80 removed it: the agent-countersigned ISSUANCE entry of step 5.3 proves the agent holds the key it registered, so the challenge proved the same thing twice. The transition table now moves PROVISIONING straight to ACTIVE; VERIFYING stays in the vocabulary and is never entered. What remains of the step is the Store guarantee that transactions on one agent are serialised, which step 5.3's activation relies on.

### Slice 3: Hosting on the agent's name

Scenarios: `agent-jwks` (core).

- [x] **3.1 Host routing.** Requests whose `Host` is a registered agent FQDN are routed to that agent's handlers; everything else to the API. Done when a request with a registered host reaches the agent handler and an unknown host gets 404.
- [x] **3.2 Operational JWKS.** The agent's current key served as a JWKS at the operational key path, exactly one current key with `kid` and `alg`. The status response reports the URL. Done when `agent-jwks` fetches the document by the reported URL and the key matches the one registered.
- [x] **3.3 Agent zone and fall-through routing.** Each agent stores the zone it was registered under, set by the registry at create and never by the caller. Until step 4.3 that is the configured zone; 4.3 widens it to any zone the DNS provider holds. The host router sends an unregistered host to the API instead of answering 404, since without a zone list it cannot tell a name under a zone from any other host. The `host-unknown` scenario goes. Done when a stored agent carries its zone and a request on an unregistered host reaches the API.

### Slice 4: Record, entity key, status service

Scenarios: `identity-record` (core), `record-published`, `ku-operational-key`, `ek-entity-key`, `su-status` (spec).

- [x] **4.1 Entity key.** One Ed25519 entity key for the configured entity, generated on first start into the data directory, served as a JWKS at the entity key path on the entity's host. The record's hosts derive as: `gi` is the entity, `ek` is on the entity's host, `ku` is on the agent's own name, `su` and `lr` are on the base URL; an operator who sets nothing gets them all on the zone. There is one entity for every zone the registry publishes into, so `gi` and `ek` do not depend on the agent's zone. Done when the document is served, the key survives a restart, and a scenario with the agent under one name and the entity under another produces a record that verifies.
- [x] **4.2 Canonical record.** Build the `_dnsid` TXT record with dnsid-go: required tags, `lr` pointing at this server's log prefix, `sg` signed by the entity key. `POST .../record` and `POST .../signature` as in the SDK. Done when the `canonical-record` and `sign-record` steps of `identity-record` pass.
- [x] **4.3 DNS provider and zone files.** `DNSProvider` interface with four methods: publish, update, remove and `HasZone`, a point lookup answering whether the provider holds a zone of exactly that name. The provider is the source of truth for zones, so the server needs no zone list and a newly held domain is a zone with no configuration change. Create walks the requested domain's parents, longest first, down to the top-level label, and stores the first zone a provider holds on the agent (step 3.3). A name under no zone is `domain_outside_zone`, and the configured `zone` is only the default for an agent that requested no name (since #236, registration requires a name). The registry caches zone-to-provider answers in memory for `zone_cache_ttl`, a minute by default, and stores nothing about providers. The server never answers DNS itself: a memory implementation holding a zone set for tests and the local profile, and the `zonefile` provider (`components/dns/zonefile`), which writes an RFC 1035 zone file per zone for a nameserver the operator runs to load; `HasZone` is whether the zone's file exists. `compose.yaml` runs the server with it beside CoreDNS, which the conformance workflow also runs. Done when CoreDNS serves a zone the provider wrote and an agent registers under a second zone the provider holds with no change to configuration.
- [x] **4.4 Publish and republish.** The record is published when the agent enters PROVISIONING, republished on every transition, and withdrawn on RETIRED or REVOKED. The provider also publishes the agent's address record, an A or CNAME to the host of `external_url`, beside the TXT record, so a name under a newly held zone resolves with no step by the operator. Done when `republish-record` passes and CoreDNS under `compose.yaml` reflects each transition and answers the address record.
- [x] **4.5 Status service.** The `su` document: current spec state, last transition timestamp, reason code when REVOKED. Done when `su-status` passes for a PROVISIONING agent and an ACTIVE one.
- [x] **4.6 Spec suite harness.** The runner takes `--agent-fqdn` and `--resolver`, reads the TXT record, and runs `record-published`, `ku-operational-key`, `ek-entity-key` and `su-status` from the URLs in it. Against this server the core suite creates the agent and hands the name over. Done when the spec suite passes with no knowledge of `/api/v1`.

### Slice 5: Transparency log and lifecycle

Scenarios: `log-checkpoint`, `log-tiles`, `log-issuance-entry` (spec), `tlog-issuance` (tlog-write), `agent-lifecycle` minus OIDC steps (core), `agent-retirement` (lifecycle).

The log comes first because activation is an ISSUANCE entry appended to it: until 5.3 lands nothing moves an agent to ACTIVE, so no end-to-end run can retire one. Steps 5.1 to 5.3 were slice 7's 7.1 to 7.3 until 2026-10-25; 7.4's lifecycle entries land with 5.5 and 5.7.

- [x] **5.1 Log storage.** tessera with posix storage under the data directory, one log per server, Ed25519 log key generated on first start, scope and origin from configuration. Decide here how the checkpoint gets an accepted timestamp, a witness cosignature or the local profile cosigning its own, because dnsid-go's environment-configured verifier refuses a checkpoint without one. Done when a checkpoint is served and verifies against the log key.
- [x] **5.2 Read surface.** `checkpoint`, `tile/{L}/{N}`, `tile/entries/{N}` and `dnsid-policy` under the configured log prefix. Done when `log-checkpoint` and `log-tiles` pass.
- [x] **5.3 Issuance entries.** `POST .../tlog/issuance/prepare` and `POST .../tlog/events` accepting an agent-signed ISSUANCE entry, appended on activation, with `lr` in the record now pointing at a live log. Done when `tlog-issuance` passes and `log-issuance-entry` finds the entry through the record.
- [x] **5.4 Events.** Every transition, registration included, emits an `Event` (`CREATED`, `ACTIVE`, `REVOKED`, `RETIRED`; `ACTIVE` was `READY` until ADR 0009, and a cancel emits `CANCELLED` since #249) to the `EventSink` the `events` block selects, after the transition commits. The `log` plugin, the default, writes a line per event, and `none` drops them. This step was first to store events and page them at `GET .../events`. ADR 0006 changed it before it merged: nothing is stored, `Store` has no event methods, and the route is out of the reference contract, so dnsid-go's `GetAgentEvents` gets 404 here. Done when each transition's event reaches the sink after the commit, a rolled-back one emits nothing, and the `log` plugin writes the registration's event under the no-file profile.
- [x] **5.5 Revoke and cancel.** `POST .../revoke` with a reason code, `POST .../cancel` for a PENDING or PROVISIONING agent. The `su` document carries the reason, and the REVOCATION entry is appended through the pending-entry journal after the transition commits, chained to the chain head the ISSUANCE left on the agent; #53's REVOCATION half landed here. Done when `revoke`, `wait-revoked` and `jwks-tombstone` pass, `su-status` passes for a REVOKED agent, and the entry appears in the log after `agent-lifecycle`.
- [x] **5.6 List.** `GET /api/v1/agent` with paging. Done when `list-agents` passes.
- [x] **5.7 Retire.** `POST .../retire`, idempotent, refuses revoke after retire, JWKS still served for a retired agent, record withdrawn, and the RETIREMENT entry appended through the pending-entry journal after the transition commits, chained to the agent's chain head as 5.5's REVOCATION is; #53's RETIREMENT half landed here, which completes #53. Done when `agent-retirement` passes and the entry appears in the log.
- **5.8 Moved.** Signature-checked activation (#121) is needed only when the entity key is outside the server, so it moved to slice 13 as step 13.3.
- [x] **5.9 Reconcile in-flight log writes.** A retry that finds an ISSUANCE preparation still `submitting` looks for its entry in the log, from the size recorded before the append to the current checkpoint, and finishes the activation with the entry's index or appends the same bytes again; on start the registry does the same for every preparation left in flight (#123). Steps 5.5 and 5.7 append through the same path, so take this before them. Done when the registry tests recover an agent after an append that errors, a republish that is refused and a restart.

### Slice 6: API keys and roles

Scenarios: `auth-token` (auth), `agent-reject` (auth).

- [x] **6.1 Tokens.** The `token` authenticator. On first start it writes two tokens under `data`, `admin.token` and `api.token`, in plaintext with mode `0600`, and reads them back at every later start; the process keeps only their SHA-256. A request with `Authorization: Bearer <token>` authenticates as that token's role, admin or user. To replace a token, the operator deletes its file and restarts. The `/api/v1/api-keys` routes, never built, leave the contract. Done when `auth-token` passes and the conformance workflow's sqlite profile runs its suites with the token instead of the anonymous authenticator.
- [x] **6.2 Roles.** A route table naming the role each route needs, and 403 `forbidden` for the user token on a route that needs admin. There are no key-management routes and no key store. Done when the user token gets 403 on an admin route a test mounts, and the admin token reaches it.
- [ ] **6.3 Reject.** `POST .../reject`, which left the contract in #233 while unbuilt, returns for an admin on a PROVISIONING agent. Done when `agent-reject` passes.

### Slice 7: Transparency log

Moved into slice 5 on 2026-10-25 as steps 5.1 to 5.3, with the lifecycle entries folded into 5.5 and 5.7, so that activation lands before the lifecycle steps. No steps remain here; the slices after it keep their numbers.

### Slice 8: Key rotation

Scenarios: `key-rotation` (lifecycle).

- [x] **8.1 Prepare.** `POST .../tlog/key-rotation/prepare` takes the `previous_key_id` and `public_key` of dnsid-go's `KeyRotationPreparationRequest` and returns the unsigned KEY_ROTATION entry for an ACTIVE agent, chained to the last entry submitted for it. It refuses an agent that is not ACTIVE, a `previous_key_id` that is not the current key, and a new key that fails to parse or is unchanged. Nothing is stored, since the entry carries the new key whole, and submit still refuses KEY_ROTATION (#187). Done when a `tlog-write` scenario sees the prepared entry and each refusal.
- [x] **8.2 Submit.** `POST .../tlog/events` accepts a KEY_ROTATION entry the agent signed with its previous and new keys, checks both signatures and the chain from the last entry submitted for the agent, and journals it. Once it is in the log the new key is the one key at `ku`, status reports the KEY_ROTATION chain head and the agent stays ACTIVE (#188). Done when a `tlog-write` scenario sees the agent's `ku` document and status after a rotation.
- [x] **8.3 Journal edge cases.** A KEY_ROTATION goes through the pending-entry journal, so its recovery and ordering rules hold for it: resume finishes a KEY_ROTATION left in flight, a REVOCATION queued behind one finishes after it, a second rotation chains from the first, and the same bytes answer from the queue or the head until the stream moves past them, then 409 (#189). Done when the registry tests cover each case.
- [x] **8.4 End to end.** The lifecycle `key-rotation` scenario rotates an agent's key as an operator's client does, with dnsid-go's `c2sptlog.RotateManagedOperationalKey`: it prepares, signs with both keys and submits, polls the status until the chain head is the KEY_ROTATION, and resumes to make the new key its own. The submit's accepted answer for a KEY_ROTATION names the new key as `key_id` (#55). Done when `key-rotation` passes: the operational key document serves exactly one key, the new one, checked as `ku-operational-key` checks it, the status document says ACTIVE, and dnsid-go verifies the agent's history as its ISSUANCE then the KEY_ROTATION to that key.

### Slice 9: OIDC

Scenarios: `oidc-discovery`, `oidc-token-exchange` (oidc); completes `agent-lifecycle`.

- [ ] **9.1 Issuer.** Discovery document and issuer JWKS at the issuer URL derived from configuration. Done when `oidc-discovery` passes.
- [ ] **9.2 Token exchange.** The token endpoint exchanging an agent-signed assertion for an issuer token; revoked agents are refused. Done when `token-exchange` and `token-rejects-revoked` pass and `agent-lifecycle` is complete.

### Slice 10: SQLite store

- [x] **10.1 Store.** `sqlite` with a pure-Go driver so the static binary stays static, the schema created on open (migrations start after the first release), single-writer. Done when `storetest` passes against it. Landed with step 1.4, since the memory store is the same package at `:memory:`.
- [x] **10.2 Wiring.** CI runs every suite with `--release` against both store profiles, the no-file local profile at `:memory:` and the sqlite block with a `path` on the `/data` volume, using the loader from step 1.7. Done when both runs are green. Landed with step 1.7 and `.github/conformance/sqlite.yaml`; `--release` went with ADR 0004, and godog fails the run on any failed scenario.

### Slice 11: DNS providers

- [x] **11.1 Provider contract test.** `dnsprovidertest.Run`, in `components/dns/dnsprovidertest`, exercising publish, update, remove and `HasZone`, run against the memory and zonefile providers. Done when both pass it. Landed with #63; `Run` takes the zones, so it can also run against a real account.
- [x] **11.2 Zone files.** The `zonefile` provider, landed with 4.3: a zone file per zone that CoreDNS, BIND, NSD or Knot loads; `HasZone` is whether the zone's file exists. The spec suite through CoreDNS resolving the written zone is 4.6's.
- [ ] **11.3 Route 53.** The only package that imports the AWS SDK; `HasZone` is `ListHostedZonesByName` with the exact name, never a walk of the account's zones. Done when the contract test passes against a fake and no other package imports it.
- [x] **11.4 Name.com.** `HasZone` is a lookup of the one domain by name. Done when the contract test passes against a fake of the Name.com API. Landed with #66; `TestLive` runs the same contract against a real account.

### Slice 12: Developer environment and CLI

- [ ] **12.1 `dnsid-devenv`.** `up`, `down`, `env` and `reset` over a state directory. `up` starts the server and CoreDNS as `compose.yaml` does, with the `zonefile` provider, generates a private CA, and terminates TLS for the agent and zone hosts in front of the server, since the server itself never does. `env` prints the base URL, the resolver address, the CA file and the key, so the runner and the SDKs need no flags. The server answers whether a host is a registered agent on a small route for the TLS terminator's on-demand certificates, so a name under a new zone needs no certificate step. Done when, after `up`, an agent registers and verifies with the standard SDK through the local resolver and the private CA, the spec and core suites pass, and after `down` and `up` the same agent verifies again with no new record or event written.
- [ ] **12.2 Protocol CLI.** The `dnsid` commands that operate an agent against any registry: register, status, revoke. Done when the runner's agent-side steps can be replaced by CLI invocations in a shell test.

### Slice 13: Self-managed agents (optional feature)

Scenarios: named when each step's task is written (self-managed).

A self-managed agent is one whose owner is the only holder of its entity key. The server cannot sign the agent's log entries, so it cannot revoke or retire the agent on its own; where the server hosts the public keys does not change that. Each step's details are decided when its task is written.

- [ ] **13.1 Setting and gate.** Self-managed registration is off unless the operator turns it on. Done when a default server refuses it with a code the runner reads as a skip.
- [ ] **13.2 The owner's entity key.** The server learns the owner's entity key and checks the record against it. Done when the runner, playing the owner, registers an agent whose record the server accepts.
- [ ] **13.3 Signature-checked activation.** A self-managed agent is activated through an ISSUANCE entry the owner signed, since the server cannot sign one for a key it does not hold (#121). Done when the runner activates an agent through an entry it signed as the owner.
- [ ] **13.4 Owner-signed revoke and retire.** A self-managed agent is revoked or retired through an entry the owner signed, since the server cannot sign one (#148). Done when the runner revokes and retires agents through entries it signed as the owner.

## Not scheduled

- **Verifier sidecar.** A separate credentialless process for outbound DNS and TLS checks. Any outbound check slice 13 needs runs in-process; splitting it out is a deployment choice to make when there is a deployment.
