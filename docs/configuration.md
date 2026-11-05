# Configuration

The configuration file: the server's own fields, and the block that selects a plugin for each replaceable part. [ADR 0003](adr/0003-configuration-file-per-plugin.md) records why the file has this shape. To add a plugin, see [Add a plugin](plugins.md).

## The file

The server reads one YAML file, named by the `--config` flag or the `DNSID_CONFIG` variable. The `serve` command has two flags, `--config` and `--listen`; every other setting is in the file. When `--listen` or `DNSID_LISTEN` is set, it overrides the file's `listen` field.

```yaml
listen: :8080
data: /data
zone: agents.example.com
entity: example.com
external_url: https://registry.example.com
store:
  name: sqlite
  config:
    path: /data/registry.db
auth:
  name: token
signer:
  name: file
```

The top level is closed. A field that is not in the following table fails the start with the field named, so a misspelt key cannot fall back to a default unnoticed.

| Field | Default | Meaning |
|---|---|---|
| `listen` | `:8080` | The address the HTTP server binds. The default binds every interface, since the container does not terminate TLS and runs behind the operator's ingress. |
| `data` | `/data` | The directory on the persistent volume for the store, the log, the pending-entry journal `journal.db` and key material. The container has one volume, at `/data`. |
| `zone` | required | The default managed zone: the one an agent that requested no name is named under. See [Managed zones](#managed-zones). |
| `entity` | the zone | The accountable entity, the `gi` of every record this registry publishes and the host of the entity key. |
| `external_url` | `https://<zone>` | The origin address written into the `_dnsid` records for the HTTP endpoints directed at this server: every agent's status document (`su`) and the local log (`lr`), such as `https://registry.example.com`. Every agent's name is also pointed at its host by the address record the registry publishes. An absolute `https` URL with a host and nothing else; `http` is refused, since the draft requires `su` over HTTPS and a relying party rejects a record without it. The loader takes any string, the server checks the form at start. See [The record's hosts](#the-records-hosts). |
| `zone_cache_ttl` | `1m` | How long the registry keeps the DNS provider's answer about whether a zone exists, positive or negative, as a duration such as `30s`. See [Managed zones](#managed-zones). |
| `resume_interval` | `1m` | The time between two runs of the resume pending process, which retries the log entries the pending-entry journal holds and writes the warning lines, as a duration such as `30s`; a negative one fails the start. Each acknowledged submit is appended at once, not on this interval. See [The `tlog` block](#the-tlog-block). |
| `error_codes` | `default` | The error code profile: `default`, `legacy`, or the path of a YAML file mapping keys to error codes, relative to `data` unless absolute. See [Error codes](#error-codes). |
| `log_format` | `json` | How the server writes its log to standard error: `json`, one JSON object per line, or `text`, one line of `key=value` pairs. Any other value fails the start naming the field. The no-file profile writes JSON. The start line names the format as `log_format`. See [Failures in the log](#failures-in-the-log). |
| `store` | the sqlite plugin | The registry's store. See [Blocks](#blocks). |
| `auth` | none: every `/api/v1` request is refused | The server's authenticator, which establishes who a `/api/v1` request comes from. See [Blocks](#blocks). |
| `signer` | the file plugin | The entity key, which signs every record. See [Blocks](#blocks). |
| `dns` | the memory plugin holding `zone` | The registry's DNS provider, which says which zones exist and publishes the records. See [Blocks](#blocks). |
| `tlog` | the tessera plugin | The transparency log. See [Blocks](#blocks). |
| `events` | the log plugin | Where the event of every transition goes. See [The `events` block](#the-events-block). |

## Without a file

With no `--config`, the server runs the local profile: the `listen` and `data` fields at their defaults, the zone `test` with `registry.test` as the entity and `https://test` as the external URL, the sqlite plugin at `:memory:`, the anonymous authenticator, the memory signer, the memory DNS provider holding `test`, and the tessera log on a directory under the system's temporary directory with both of its keys generated in memory, named in the start lines and removed at exit. Nothing survives exit, and no request needs a credential. The container image starts in this profile, and the conformance workflow's first run uses it.

## Managed zones

The DNS provider is the source of truth for zones: a zone exists when the provider holds it, and the server keeps no list of its own. `POST /api/v1/agent` with a `domain` asks the provider about the name itself and then each of its parents, longest first, until one is held; that zone is the agent's, so a name that is itself a held zone registers at the zone apex, and a name at or under no held zone is refused with `domain_outside_zone`. The walk goes down to the top-level label; the server keeps no list of public suffixes, so a provider that holds `test` makes `agent.example.test` a name, which is how the local profile works. The provider's answers are kept for `zone_cache_ttl`, a minute unless the file says otherwise, positive and negative. A burst of refused names therefore asks the provider once per zone, and a zone added after a refusal is seen after the entry expires. A test profile sets it to a second or less; under a millisecond an answer is gone by the next request. The cache holds the thousand zones asked about most recently. A request without a `domain` gets `<label>.<zone>`, so `zone` is the default for an agent that asked for no name and nothing more. The provider must hold it, and the server fails the start when it does not.

Two names are never agents, whatever zone covers them: the `entity`, whose host serves the entity key document, and the host of `external_url`, which serves the API. The server routes a request by its host, and an agent there would take those documents' place, so both are refused with `domain_reserved`. The local profile has the API on its zone, `https://test`, so there `test` is refused while the apex of a second held zone is not. An agent at an apex also needs the host of `external_url` to be an IP literal. A name there would put a `CNAME` beside the zone's SOA and NS, which DNS forbids (RFC 1034, section 3.6.2), so that registration is refused with `apex_needs_address`. Publishing the TXT record alone was the alternative; it would leave a name that does not resolve.

The zone and the entity are DNS names; the loader does not check them, the server normalises them at start and fails on one that is not a name.

A file must name its zone. There is no default, for the same reason the `store` block's default is a file: a file means a deployment, and a deployment does not register agents under a zone it never chose. The local profile uses `test`, the top-level domain reserved for testing (RFC 6761), under which nothing resolves on the public Internet.

The entity is who answers for the agents: the `gi` tag of their records, and the host of the entity key. It defaults to the zone, so one name serves both; an operator whose organisation's name differs from the zone it hands out agents under, such as `example.com` over `agents.example.com`, sets it. The entity needs at least two labels, since dnsid-go refuses a record whose `gi` is a bare top-level domain; that is why the local profile's entity is `registry.test` rather than its zone. There is one entity, and one entity key, for every zone the registry publishes into.

## The record's hosts

Every agent's `_dnsid` record names four documents by URL, and the server derives their hosts from its configured names, API origin and log prefix: the operational key (`ku`) is on the agent's own name, the entity key (`ek`) is on the `entity`, the status document (`su`) is on `external_url`, and the log (`lr`) is on the selected log plugin's public prefix (the local plugin uses `external_url` plus `/tlog`). An operator who sets only `zone` gets them all on the zone, which then has to be the host the API is reached at. An operator whose API is on another name, such as `registry.example.com`, sets `external_url` to that origin, so `su` and the local log's `lr` point where the documents are served. The entity key is served on every host that reaches the API, so the entity's name has to reach the server too. One ingress in front of every name is the simplest way.

## The log

Every record's `lr` names the selected log by its scope and public prefix. The local log uses `external_url` plus `/tlog`; the remote plugin uses its configured `prefix`. The log's origin is the host and path of that URL, so `https://registry.example.com` gives `registry.example.com/tlog`. The origin is the first line of every checkpoint and the name of the log key. The scope is the `tlog` block's `scope`. The default, `public`, means that a relying party verifies the log with its default trust rules, which require `https`. `testnet` and `private-<name>` are for logs that a relying party trusts by explicit configuration, and dnsid-go accepts `http` under them. For the local plugin, the server generates the log key and the witness key into the data directory on first start and names them for the origin. If `external_url` changes later, the next start fails and names both origins, because a verifier rejects a log signed under another name. For more information, see [The `tlog` block](#the-tlog-block).

## The address record

An agent's records are published into its zone through the DNS provider after its ISSUANCE entry is in the pending-entry journal, and withdrawn after it is retired or revoked. Registration writes nothing to DNS. The resume pending process writes what the stored state calls for, the records or none, after the store moves and before the log walk. It repeats the write on every run until the provider takes it, and no store transaction calls the provider. A provider failure is logged on the entry's warning line and never fails a submit, a revoke or a retire. The status route's `dns_published` is best effort and reports what the state calls for: true for an ACTIVE agent and for a PROVISIONING one whose ISSUANCE is journaled, false otherwise.

Two records go under the name: the signed `_dnsid` TXT record at `_dnsid.<fqdn>`, and the address record at `<fqdn>` itself, an `A` or `AAAA` when the external URL's host is an IP literal and a `CNAME` when it is a name, both with a TTL of five minutes. The address record is what makes a name under a zone the registry has just started holding resolve to the front end that serves the agent's documents, with nothing added by hand. Its target is the host of `external_url`: the one front end that reaches the API is where the agents' names go too, since the server serves each agent's operational key document on the agent's own name. An operator who needs an `A` record rather than a `CNAME`, as a name at a zone apex does, gives `external_url` an IP literal, `https://192.0.2.10`, which dnsid-go accepts in `su`. For an agent at a zone apex the `A` or `AAAA` sits beside the zone's SOA and NS, where a `CNAME` cannot, so an external URL whose host is a name refuses the apex (see [Managed zones](#managed-zones)).

## Error codes

Every refusal the server answers has an error code, the `error` member of the body, which a client matches on; the `message` beside it is for a person. Each kind of refusal has a stable key, and an error code profile maps every key to the error code the server answers. The `error_codes` field names the profile: a built-in one, or the path of a YAML file. The codes the [API surface](surface.md) and the conformance suites name are the `default` profile's, so a server running another profile fails the scenarios that check a respelt code, on purpose.

Two profiles are built in:

- `default`: this server's own codes, in lower case. A file with no `error_codes` field runs it, as does the no-file profile.
- `legacy`: the `default` codes with the three this server sends that dnsid-go v0.40.0 classifies a submission by in dnsid-go's spelling. Under `default`, dnsid-go reads a 409 `submission_busy` as a rejected submission and gives up; under `legacy`, it reads `TLOG_SUBMISSION_BUSY` as a pending one and retries the same bytes. The other two codes it classifies the same way under both, by status under `default` and by name under `legacy`. The busy key answers on the revoke, cancel and retire routes as well as the events route, so those routes follow.

To switch a server to `legacy`, add one line to its file:

```yaml
error_codes: legacy
```

A file of your own is a YAML map from key to error code:

```yaml
entry_busy: SUBMISSION_BUSY
tlog_unavailable: LOG_UNAVAILABLE
```

A name other than `default` or `legacy` is a path, read at start. A relative path is read under `data`, so `error_codes: error-codes.yaml` reads `/data/error-codes.yaml` by default; an absolute path is read as written, such as a file mounted read-only beside the configuration file. The start fails when the file names a key that is not in the following table, or maps a key to an empty code. It also fails when two keys map to the same code, a key the file leaves out included, since a client could not tell those two refusals apart. A key the file leaves out takes the `default` profile's code, and the start line is preceded by one warning naming every such key. The start line names the profile as `error_codes=`.

| Key | `default` | `legacy` | Status | When |
|---|---|---|---|---|
| `self_managed_disabled` | `self_managed_disabled` | the same | 403 | A registration that is not managed. |
| `invalid_domain` | `invalid_domain` | the same | 400 | A registration whose domain is not a DNS name. |
| `domain_outside_zone` | `domain_outside_zone` | the same | 400 | A registration whose domain no held zone covers. |
| `domain_reserved` | `domain_reserved` | the same | 400 | A registration for the entity or the external URL's host. |
| `apex_needs_address` | `apex_needs_address` | the same | 400 | A zone apex registration while the external URL's host is a name. |
| `invalid_public_key` | `invalid_public_key` | the same | 400 | A registration with no key or one that is not an operational key. |
| `invalid_capabilities_url` | `invalid_capabilities_url` | the same | 400 | A `capabilities_url` the record's `cu` tag cannot carry. |
| `agent_exists` | `agent_exists` | the same | 409 | A registration of a name already taken. |
| `not_found` | `not_found` | the same | 404 | An agent, document, tile or route that does not exist. |
| `method_not_allowed` | `method_not_allowed` | the same | 405 | A method other than GET on a document or the log's read routes. |
| `bad_request` | `bad_request` | the same | 400 | A request the document or the route refuses, such as an entry over the size limit or an unknown revocation reason. |
| `invalid_cursor` | `invalid_cursor` | the same | 400 | An agent list cursor this server did not issue. |
| `signing_kid_empty` | `signing_kid_empty` | the same | 422 | A record request with no `signingKid`. |
| `signing_kid_mismatch` | `signing_kid_mismatch` | the same | 422 | A record request naming a key other than the entity key. |
| `wrong_state` | `wrong_state` | the same | 409 | A request the agent's state does not allow. |
| `wrong_agent` | `wrong_agent` | the same | 409 | A revoke or retire whose `agent_id` is not the agent the path names. |
| `invalid_entry` | `invalid_entry` | `TLOG_INVALID_ENTRY` | 422 | A submitted body that is not a log entry the route takes. |
| `preparation_mismatch` | `preparation_mismatch` | `TLOG_PREPARATION_MISMATCH` | 422 | An entry whose domain, `gi`, `ek` or `ku` is not the agent's, the entity's, the entity key or the registered key, or other bytes than the entry already submitted. |
| `signature_invalid` | `signature_invalid` | the same | 422 | An entry without a valid operational countersignature. |
| `entry_busy` | `submission_busy` | `TLOG_SUBMISSION_BUSY` | 409 | A submit, revoke, cancel or retire while another log entry for the agent is being submitted. |
| `tlog_unavailable` | `tlog_unavailable` | the same | 503 | No transparency log, or one that did not answer. |
| `unauthorized` | `unauthorized` | the same | 401 | A `/api/v1` request with no credential the authenticator accepts. |
| `internal` | `internal` | the same | 500 | A fault in a handler. |
| `internal_server_error` | `internal_server_error` | the same | 500 | A request the validator could not check. |
| `not_implemented` | `not_implemented` | the same | 501 | A route no step has landed yet. |

`internal_server_error` and `internal` are both 500: the first is the request validator's, for a request it could not check against the embedded document, and the second a handler's fault.

## Failures in the log

Every failure the server meets after it starts writes one line, with its cause, at the moment it happens. A request whose journaled entry fails meets two failures and writes two lines: the attempt line for the entry, which stays in the journal, and `request failed` for the caller's 500. Every line has `time`, `level` and `msg`, the standard `log` package's lines included, in the format `log_format` selects. Each line in the following table has a fixed `msg` with what varies in keys, so a pipeline finds it by its `msg`. A refusal answered 4xx, a request whose client went away, and a call that finds another holding the agent are not failures, and write nothing.

| Failure | Level and `msg` | Keys | What to look at |
|---|---|---|---|
| A request answered 500, or a submit answered 503 `tlog_unavailable` because the log did not answer | ERROR `request failed` | `method`, `path`, `status`, `error` | The `error`: the store, the entity key's signer, a log read or the journal. The response body carries no detail. |
| An attempt at a journaled entry failed: a store move, a DNS write, a lookup, an append or the finish after it, whether in the background append after a submit's 202, a request or a run of the resume pending process; or the store failed to read the agent first | WARN `a failure occurred while attempting a log entry` | `fqdn`, `seq`, `type`, `error` | The `error` names the log, the DNS provider or the store. The entry stays in the journal, and the next run retries it. One attempt can fail more than one step, such as a store move and then the finish, and writes a line for each. A log that stops publishing checkpoints shows up here once an entry waits on it. |
| Recording a failed attempt in the journal failed | ERROR `journal write failed` | `fqdn`, `seq`, `error` | The data volume, such as a full disk. The attempt's own line follows, and the `pending log entry` line's `attempts` stops rising while the journal cannot be written. |
| Reading an agent's entries from the journal failed | ERROR `journal read failed` | `fqdn`, `error` | The data volume. |
| A run of the resume pending process failed to read the journal | WARN `resuming pending log entries` | `error` | The data volume. |
| A run of the resume pending process is due while the previous one is still going | WARN `the resume pending process is still running` | `running_for` | One line per `resume_interval` while that run lasts. `running_for` is the time since it started, in nanoseconds in JSON and as a duration such as `5m0s` in text. A storage write or a DNS provider call that never returns; see [The `tlog` block](#the-tlog-block). |
| An entry is still in the journal after a run of the resume pending process | WARN `pending log entry` | `fqdn`, `seq`, `type`, `age`, `attempts`, `last_error` | One line per entry per run, also for an entry no attempt touched in that run, such as one another call held. `age` is the time since the entry was journaled, in nanoseconds in JSON and as a duration such as `1h0m0s` in text. See [The `tlog` block](#the-tlog-block). |
| The start failed | ERROR `dnsid-server failed`, then exit status 1 | `error` | The `error` names the field, plugin or file. A failure before the file's `log_format` is read is written in JSON. |
| Closing the log, the journal or the store at shutdown failed | ERROR `closing the log`, `closing the journal` or `closing the store` | `error` | The data volume. |

A JSON line looks like this:

```json
{"time":"2026-11-09T10:00:00.123456789Z","level":"WARN","msg":"a failure occurred while attempting a log entry","fqdn":"alice.agents.example.com","seq":0,"type":"ISSUANCE","error":"..."}
```

`GET /health` answers 200 whatever the log says: it is liveness only, and the server keeps accepting submits while the log or the DNS provider fails.

## Metrics

`GET /metrics` serves the server's metrics in Prometheus's text exposition format, on the one port. It needs a principal as `/api/v1` does: either token under the `token` plugin, anyone under `anonymous`, and no one with no `auth` block. Nothing configures it. Every metric counts what passes through the server or the registry; none is read from the log or the store. No label takes an agent's name, a request path, a token or an error message, so the set of series is bounded.

| Name | Type | Labels | What it counts | What to look at |
|---|---|---|---|---|
| `http_requests_total` | counter | `method`, `route`, `status_code` | Every request answered, the `request failed` line's 500 and 503 among them under their `status_code`. `route` is the pattern that served the request, such as `/api/v1/agent/{fqdn}/status` or `/tlog/checkpoint`, or `unmatched` for a request no pattern served: a 404, a 405 from the mux, a 401, a 500 from the host router or the authenticator, or a `CONNECT`. On an agent's host every path but the key document is `/`. A method outside `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS` is `other`. | A rising rate of 500 or 503, the codes the `request failed` line explains; a 501 is a route no step has landed. |
| `http_request_duration_seconds` | histogram | the same | The time to answer, in the Prometheus client's default buckets from 5 ms to 10 s. | A route whose latency moves. |
| `dnsid_log_entry_attempt_failures_total` | counter | `type` | Each `a failure occurred while attempting a log entry` line, by the entry's type. | The log, the DNS provider or the store, as that line's `error` says. |
| `dnsid_journal_failures_total` | counter | `op`: `read` or `write` | Each `journal write failed` line as `write`, and each `journal read failed` or `resuming pending log entries` line as `read`. | The data volume. |
| `dnsid_pending_log_entries` | gauge | | The entries still in the journal after the last run of the resume pending process that read it: that run's `pending log entry` lines. | An entry that stays: its line's `last_error`. |
| `dnsid_pending_log_entry_oldest_age_seconds` | gauge | | The age of the oldest of them, 0 with none. | The same. |
| `dnsid_resume_pending_last_run_timestamp_seconds` | gauge | | When the last run of the resume pending process ended, failed or not, in Unix seconds; when the server started, before the first run ends. | A run that has not ended, which the line `the resume pending process is still running` reports. |
| `go_*`, `process_*` | the Prometheus client's standard collectors | | Goroutines, memory, garbage collection, open file descriptors, CPU. | |

The two gauges are set at the end of each run of the resume pending process that read the whole journal, every `resume_interval`. A run that cannot read it counts each failed read as a `read` failure and leaves them as they were. A log that stops integrating shows as the oldest age rising and attempt failures counting within one `resume_interval` of the first entry that needs it. A run that never ends freezes those two gauges, and shows instead as the last-run timestamp falling behind. A slow run that ends falls behind too: while the log does not answer, each agent's attempt waits out its five seconds, so a run over a few dozen agents can take longer than three intervals. The `pending log entry` lines tell the two apart: a slow run writes them when it ends, and a run that never ends writes none.

A scrape configuration. The server writes `api.token` with mode `0600` under its own user, so give Prometheus a copy its own user can read, and never mount the server's data volume into Prometheus, since the volume also holds the admin token and the keys:

```yaml
scrape_configs:
  - job_name: dnsid-server
    static_configs:
      - targets: ["registry.example.com:8080"]
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/dnsid-api.token
```

Five alerting rules to start from, with the default `resume_interval` of one minute. The last fires while the journal cannot be read or written, when the two gauges keep the values of the last run that read it:

```yaml
groups:
  - name: dnsid-server
    rules:
      - alert: DNSidLogEntryStuck
        expr: dnsid_pending_log_entry_oldest_age_seconds > 5 * 60
        for: 1m
        annotations:
          summary: a log entry has been pending for over five resume intervals
      - alert: DNSidResumePendingStalled
        expr: time() - dnsid_resume_pending_last_run_timestamp_seconds > 3 * 60
        for: 1m
        annotations:
          summary: no run of the resume pending process has ended for three resume intervals
      - alert: DNSidLogEntryAttemptsFailing
        expr: rate(dnsid_log_entry_attempt_failures_total[5m]) > 0
        for: 10m
        annotations:
          summary: attempts at log entries keep failing
      - alert: DNSidServerErrors
        expr: sum(rate(http_requests_total{status_code=~"500|503"}[5m])) > 0
        for: 5m
        annotations:
          summary: the server is answering 5xx
      - alert: DNSidJournalFailing
        expr: increase(dnsid_journal_failures_total[5m]) > 0
        for: 5m
        annotations:
          summary: the pending-entry journal cannot be read or written
```

## Blocks

Each replaceable part is one block with two fields.

```yaml
store:
  name: sqlite        # which plugin
  config:             # that plugin's settings, which only the plugin reads
    path: /data/registry.db
```

- The `name` field selects the plugin. An unknown name fails the start and lists the names this binary knows: `unknown store.name "postgres" (known: sqlite)`. A block without a `name` selects the part's default plugin, where the part has one; the `auth` part has none.
- The `config` field is a map that the loader hands to the plugin without reading it. A key the plugin does not declare fails the start with the key named. A block can leave `config` out when the plugin's defaults are what the operator wants.

### The `store` block

| Plugin | `config` keys | Default |
|---|---|---|
| `sqlite` | `path`: the database file, or `:memory:` | `registry.db` under `data` |

A file with no `store` block runs sqlite on `registry.db` under `data`. This differs from the no-file profile on purpose: a file means a deployment, and a deployment keeps its store.

### The `auth` block

| Plugin | `config` keys | Default |
|---|---|---|
| `anonymous` | none | |
| `token` | none | `admin.token` and `api.token` under `data` |

The authenticator establishes the principal of every request under `/api/v1` and of every request to `/metrics`, which needs a principal as `/api/v1` does; `/health` and `/version` need none. A request without a principal is answered `401` with the error code `unauthorized`.

A file with no `auth` block configures no authenticator, and the server refuses every `/api/v1` request. This is the deployment default, for the same reason the `store` block's default is a file: a file means a deployment, and a deployment does not accept anonymous callers by omission. A block with `config` but no `name` fails the start.

The `anonymous` plugin accepts every request as the principal named `anonymous`, so anyone who can reach the server has the whole of the API. It is what the no-file profile runs, and `serve` logs a warning at start whenever it is selected. Select it in a file only behind something that has already decided who can reach the server.

The `token` plugin holds two tokens, each in a file under `data`: the admin token in `admin.token` and the user token in `api.token`. A request whose `Authorization` header is `Bearer` and one of them reaches the API as the principal named `admin` with role `admin`, or named `user` with role `user`; any other request is answered `401`. No route tells the two roles apart yet. At a start where either file is missing, the plugin generates it with mode `0600`: 160 random bits as 32 lowercase base32 characters in groups of four joined by dashes, such as `abcd-efgh-ijkl-mnop-qrst-uvwx-yz23-4567`. The start logs the path of each file it generated and never a token; read the token from the file. An operator may write their own token into a file instead, of at least 32 characters; whitespace around it is ignored.

At every start the plugin reads both files and keeps only the SHA-256 of each token. The start fails, naming the file, when a file's mode lets group or other access it, when a file cannot be read, is larger than 4096 bytes or holds fewer than 32 characters, and when both files hold the same token. Fix a mode with `chmod 600`; the plugin never changes a mode and never replaces a file it found. To replace a token, delete its file and restart, and the server generates a new one. The files are as secret as `entity.jwk` beside them: back them up with the store, or plan to replace both tokens when the volume is restored without them. The conformance workflow's [sqlite profile](../.github/conformance/sqlite.yaml) selects this plugin.

### The `signer` block

| Plugin | `config` keys | Default |
|---|---|---|
| `file` | `path`: the key file | `entity.jwk` under `data` |

The signer holds the entity key: the Ed25519 key that signs every record this registry publishes and whose public half is the entity key document. A file with no `signer` block runs the `file` plugin. It reads the private key from its file at start and, when there is no file, generates one and writes it there with mode `0600`. The file is a private JWK (`kty` OKP, `crv` Ed25519, `x`, `d`, and the `kid` and `alg` the document serves), so the same key signs across restarts. A file that is not such a key fails the start rather than being replaced. Back the file up with the store: a registry that loses its entity key starts with a new one, and every record signed with the old key stops verifying until it is signed again. A key that leaks lets anyone sign records in the entity's name. At start the registry has the signer sign a probe, and refuses to start when it cannot or when the signature does not verify against the key it serves.

The no-file profile instead generates a key at start and keeps it in the process alone, since that profile writes nothing to disk, and `serve` logs a warning that the key is lost at exit. A configuration file cannot select this signer: every restart would change the key, and no record signed before the restart would verify again.

### The `dns` block

| Plugin | `config` keys | Default |
|---|---|---|
| `memory` | `zones`: the zones the provider holds besides `zone` | no extra zones |
| `zonefile` | `dir`: the directory of the zone files; `zones`: the zones created at start besides `zone`; `nameserver`: the name in each zone's SOA and NS | `zones` under `data`; no extra zones; `ns.<zone>` |

The DNS provider says which zones exist and publishes each agent's records into its zone. The server never answers a DNS query itself: a nameserver the operator runs serves what the provider wrote. A file with no `dns` block, and the no-file profile, run the `memory` plugin holding `zone` alone.

The `memory` plugin keeps the zones and the records in the process, where nothing resolves them. It always holds `zone`, and `zones` lists the others, so an agent registers under a second zone with nothing else configured. It is for tests and the local profile, and `serve` logs a warning at start whenever it is selected, since a deployment running it publishes nowhere.

The `zonefile` plugin writes one zone file per zone under its directory, named `db.<zone>`, in the RFC 1035 master file format that BIND, NSD, Knot and CoreDNS's `file` and `auto` plugins load. A zone is held when its file exists. The plugin creates a file with an `SOA` and an `NS` for `zone` and each entry of `zones` at start, and a file the operator drops into the directory is a zone from the next request on. Every publish, and every remove of records the agent has, rewrites the zone's file in one rename with the SOA serial advanced, which is what a nameserver reloads on. A publish writes even when the records are unchanged, so the resume pending process advances the serial on each run while an agent's entry waits. The plugin is meant for local testing beside such a server and owns its files: a line it did not write does not survive the next write. Give the nameserver the directory read-only; the server is the only writer under `data`.

```yaml
dns:
  name: zonefile
  config:
    zones: [other.example.test]
    nameserver: ns1.example.test
```

The providers that publish into hosted DNS land with slice 11 of the implementation plan.

### The `tlog` block

| Plugin | `config` keys | Default |
|---|---|---|
| `remote` | Required `prefix`: public log URL in `lr`; `url`: HTTP(S) transport base URL; `policy`: trusted local tlog-policy file, relative to `data` unless absolute. `scope`: reference scope | `public` scope; other fields required |
| `tessera` | `dir`: the log's directory; `key`: the log key file; `witness_key`: the witness key file; `scope`: the scope every record's `lr` names the log under, `public`, `testnet` or `private-<name>` as dnsid-go reads it, checked at start | `log`, `log.key` and `log-witness.key` under `data`; `public` |

The default log is a C2SP tiled transparency log on tessera's posix driver. The checkpoint, the tiles and the entry bundles are files under `dir`, and only this server writes them. A file with no `tlog` block, and the no-file profile, run the `tessera` plugin. The `remote` plugin connects to a separate HTTP tlog service. The block is called `tlog` so that `log` stays free for the server's own logging.

The plugin is named for the library that writes the log, as `sqlite` is. Tessera's other storage drivers and settings, such as witnesses, become keys under this block when the server surfaces them. A log written by another library, such as the `sumdb/tlog` package of the Go module checksum database, is a separate plugin. The scope belongs to the plugin because a log run elsewhere reports its own.

Each key file holds one note signing key on one line, `PRIVATE+KEY+<name>+<hash>+<key>`, which is the format tessera and dnsid-go read. The log key is named for the origin and signs every checkpoint. The witness key is named `witness.<origin>` and cosigns the checkpoint each time it is served, adding the time of the read that a relying party's freshness rule checks. The server generates each file with mode `0600` when it is missing and reads it back on later starts. A file that is not a note signing key fails the start and is left in place. A key named for another origin does the same, and the error names both origins.

The top-level `resume_interval` controls the background recovery pass. The SQLite `journal.db` holds an ordered queue per agent, preserving each entry's exact signed bytes until the store holds its move and chain head and DNS matches the store. Acceptance writes the journal without contacting the log, then answers 202. Before its first append attempt, the background worker durably records a readable log size in `from_size`. Each pass looks for the exact bytes from that bound and appends only when not found. Completion waits for checkpoint inclusion, not merely remote acceptance. A failure keeps the row, its bound and bytes. An unresolved attempt can produce another identical leaf; the method applies its logical event once. Log work is bounded to five seconds per agent. Runs do not overlap. Storage writes and DNS provider calls that never return cannot be cancelled by the log timeout. While a run waits, the gauge `dnsid_resume_pending_last_run_timestamp_seconds` stops advancing and each `resume_interval` writes `the resume pending process is still running`. The journal's exclusive lock prevents two servers using one volume. Each failed attempt writes `a failure occurred while attempting a log entry`; [Failures in the log](#failures-in-the-log) lists the failure messages. A pending entry is logged as `WARN pending log entry fqdn=<name> seq=<sequence> type=<type> age=<age> attempts=<count> last_error=<message>`. The no-file profile uses an in-memory journal.

The journal keeps the highest completed log index. At startup, before listening, the server verifies a published checkpoint under the plugin's policy and requires its size to cover that index. A missing, invalid or older checkpoint fails startup; this can indicate unavailable publication or an inconsistent backup, not necessarily a smaller integrated tree. No unpublished-size endpoint or FQDN search is required. A journal with no completed entry skips this check. Schema version 1 journals are upgraded transactionally to version 2 by removing the obsolete scan starting position; pending bytes and the highest completed index are preserved.

Back up the key files and `journal.db` with the store, and restore them together. Take the copies at one moment, with the server stopped or from a filesystem snapshot: copies taken one after another from a running server can disagree. A journal restored out of step with the log can, in rare cases, finish an entry the restored log no longer holds. The start-up check catches a log older than the entries the journal finished, but not every such case. A server that loses its log key starts a new log that no existing `lr` matches, and anyone who holds a leaked log key can sign checkpoints in the log's name. The log's policy document, which a relying party builds its trust from, lists the log key, the witness key and a quorum of that one witness. Independent witnesses are a later step of the implementation plan.

```yaml
tlog:
  name: tessera
  config:
    dir: /data/log
    scope: public
```

### Remote tlog

```yaml
tlog:
  name: remote
  config:
    prefix: https://log.example.com
    url: http://tlog:8080
    policy: /etc/dnsid/log-policy.txt
    scope: public
```

`prefix` identifies the log on the wire. `url` is the trusted operator-configured transport URL and may point to an internal HTTP service; redirects are refused. TLS is required at the public ingress for a public prefix. The policy file supplies the trusted log key, witnesses and quorum; the adapter checks that its log key names the prefix's origin. It does not fetch keys from the service.

The adapter posts canonical signed event bytes to `POST /submissions`, derives the leaf-hash submission ID locally, and polls `GET /submissions/<id>`. It returns an index only after verifying witnessed inclusion of the exact bytes and matching the returned index. Timeout and restart recovery reuse those bytes and ID. The server proxies the checkpoint, policy, tiles and entry bundles under its own `/tlog`; if the public prefix is elsewhere, that location must also serve the same log resources. Direct indexed readback uses one entry bundle and builds its inclusion proof from hash tiles at the verified checkpoint snapshot. It does not wait for a fresh stream bundle or the service's checkpoint archive, which can lag publication.

Use one registry writer per stream. The remote service must enforce stream admission and permanent exact-byte deduplication. A permanent refusal, including a stale predecessor, leaves the local journal row for operator action; this adapter does not rebuild or re-sign accepted work. New-stream admission also requires the service's whitelist to bind this registry's governance ID and entity-key thumbprint. A local journal acknowledgement can precede remote refusal. The detailed agent status keeps its pending `chain_record_status` and reports a generic `error` after failed recovery, using the configured `tlog_unavailable` code. Backend diagnostics remain in pending-entry warnings. The [HTTP adapter contract](remote-tlog-api.md) defines the wire API and failure handling.

The local Tessera plugin delegates append and publication waiting to Tessera without a dedup index or retained failed jobs. Its `Size` includes integrated entries before publication; the remote plugin reports a verified published size. Startup requires that size to cover the journal's highest completed index. Recovery does not require unique physical leaves.

Journal schema v1 is retained, including `from_size`; -1 marks a row whose first background attempt has not yet recorded a bound. Existing v1 bounds are unchanged. Experimental v2 journals from earlier revisions of this branch are rejected without modification: preserve them and use a compatible binary, not deletion to bypass the check.

The dependency is pinned to `dnsid-go v0.46.1` for its exported checkpoint verifier; the minimum Go version is `1.26.10`. This also accepts JCS fractional JWK extension members that the older SDK rejected.

### The `events` block

| Plugin | `config` keys | Default |
|---|---|---|
| `log` | none | |
| `none` | none | |

Every transition of an agent has an event, registration included: `CREATED` for the registration, `READY` for activation, `REVOKED` and `RETIRED`. The registry hands each one to the plugin this block selects after the transition commits, so an event always describes a change that happened. The server stores no events, and no route serves them (ADR 0006). The transparency log keeps the signed history a relying party reads.

The `log` plugin writes one line per event to the server's log, beside the start line, in the format `log_format` selects. A file with no `events` block, and the no-file profile, run it. The line's `msg` is `event` and the type, and its keys are the agent, the two spec states, the time, and the revocation reason and the log entry type when the transition has them:

```json
{"time":"2026-10-27T10:00:00.012345678Z","level":"INFO","msg":"event CREATED","agent":"alice.agents.example.com","from":"PENDING","to":"PROVISIONING","at":"2026-10-27T10:00:00Z"}
{"time":"2026-10-27T10:05:00.012345678Z","level":"INFO","msg":"event READY","agent":"alice.agents.example.com","from":"PROVISIONING","to":"ACTIVE","at":"2026-10-27T10:05:00Z","log_entry":"ISSUANCE"}
```

The `none` plugin drops every event. An event is lost if the server stops between the commit and the call to the plugin. A plugin that must see every transition reads the transparency log as well. Two transitions of one agent close together can reach the plugin in either order; each line's `from`, `to` and `at` give the order.

```yaml
events:
  name: log
```

### Serve the zones locally

`compose.yaml` at the repository root runs the server beside CoreDNS, for a developer's machine and the conformance workflow. The server runs [`dev/config.yaml`](../dev/config.yaml): the zone `test` with `https://127.0.0.1:8080` as the external URL, so each agent's name gets an `A` record for this machine, and the `zonefile` plugin writing under the `/data` volume. CoreDNS mounts the same volume read-only and runs [`dev/Corefile`](../dev/Corefile), which loads every `db.*` file under `/data/zones` and picks up a new or changed one within two seconds. It forwards every other name, so one resolver serves the whole machine. `make up` builds the image and starts both; `make down` stops them and keeps the volume, and `docker compose down -v` starts over. A server started on a volume that an earlier build wrote, when the store still had migration steps, fails with the store's schema error; to clear the volume, run `docker compose down -v`. `make up CONFORMANCE=1` also runs the conformance suite against the stack, with the apex scenario on the second zone the profile holds, `apex.example.test`, and `TUI=1` beside it steps through the run; the apex is registered once per volume, so a second run needs `docker compose down -v` first.

```sh
make up
dig @127.0.0.1 -p 15353 test SOA                   # the zone the server created
dig @127.0.0.1 -p 15353 _dnsid.agent.test TXT      # an agent's record, once one is registered
dig @127.0.0.1 -p 15353 agent.test A               # its address record, the external URL's host
docker compose logs coredns                       # every query CoreDNS answered
go run ./cmd/dnsid-conformance --base-url http://127.0.0.1:8080 --resolver 127.0.0.1:15353   # every suite, the spec suite through CoreDNS
```

The API is on `127.0.0.1:8080` and the resolver on `127.0.0.1:15353`, not 5353, which a machine's multicast DNS responder usually holds; `DNSID_PORT` and `DNSID_DNS_PORT` move them. The developer environment of step 12.1 adds a private CA and TLS in front of this stack.

### Test with a separate tlog

The `compose.remote-tlog.yaml` overlay adds a separate tlog service and witness. It builds them from the sibling `../tlog` checkout; set `DNSID_TLOG_SOURCE` to use another checkout. The registry calls the service at `http://tlog:8080`, while records name `https://127.0.0.1:8080/tlog` and the registry proxies standard log reads there. This development stack uses HTTP at the host ports, as the default stack does; it is not a public TLS deployment.

```sh
make up-remote CONFORMANCE=1
make down-remote
```

The first run creates fresh entity, log, index and witness keys, policy documents, a matching whitelist and the registry configuration under ignored `dev/remote-tlog/state/`. Explicit initialization is `make remote-tlog-init`; it refuses to replace an existing directory. Set `DNSID_PORT` before initialization to put its value in the public prefix and origin; changing it later requires a new set of development keys and volumes. `DNSID_DNS_PORT` moves the resolver, and `DNSID_TLOG_PORT` moves the direct service port, which defaults to `8081`.

The Compose project is `dnsid-remote`, with volumes separate from the default stack. Both stacks use the same default host ports, so stop one before starting the other. The tlog development container runs as root only to read the host-owned mode-0600 keys; use a properly provisioned nonroot deployment outside this profile. Keep the generated keys with all three data volumes. Do not point an existing registry volume at a different log.

As with the default stack, the apex scenario runs once per volume. For another run without deleting state:

```sh
go run ./cmd/dnsid-conformance --base-url http://localhost:8080 \
  --resolver 127.0.0.1:15353 --tags '~@apex'
docker compose -p dnsid-remote -f compose.yaml -f compose.remote-tlog.yaml logs dnsid-server tlog witness
```

For an intentional clean reset, stop the stack and remove its volumes with `docker compose -p dnsid-remote -f compose.yaml -f compose.remote-tlog.yaml down -v`. This deletes registry, log and witness data. Keep the keys for that empty stack, or remove `dev/remote-tlog/state/` as well to generate new ones. Never delete witness state while retaining logs it witnessed.

## Secrets

The loader reads the file as written: nothing in it is expanded from the environment, and the file carries no secret. A client library with its own credential chain, such as the AWS SDK, is given nothing in the file and finds its credentials the way it always does. A plugin that needs a credential of its own reads it from a path its block names.

## Run the container with a file

The image contains no file. Mount one and name it with `DNSID_CONFIG`:

```bash
docker run --rm -p 8080:8080 \
  -v "$PWD/dnsid.yaml:/etc/dnsid/config.yaml:ro" \
  -e DNSID_CONFIG=/etc/dnsid/config.yaml \
  -v dnsid-data:/data \
  dnsid-server:dev
```

CI mounts [.github/conformance/sqlite.yaml](../.github/conformance/sqlite.yaml) this way to run the conformance suites against the sqlite plugin on the `/data` volume. The script `scripts/conformance-image.sh` does the mounting when `DNSID_CONFORMANCE_CONFIG` names a file.
