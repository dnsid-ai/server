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
| `zone` | required | The managed zone: one the DNS provider must hold, and the default for `entity` and `external_url`. See [Managed zones](#managed-zones). |
| `entity` | the zone | The accountable entity, the `gi` of every record this registry publishes and the host of the entity key. |
| `external_url` | `https://<zone>` | The origin address written into the `_dnsid` records for the HTTP endpoints directed at this server: every agent's status document (`su`) and the log (`lr`), such as `https://registry.example.com`. Every agent's name is also pointed at its host by the address record the registry publishes. An absolute `https` URL with a host and nothing else; `http` is refused, since the draft requires `su` over HTTPS and a relying party rejects a record without it. The loader takes any string, the server checks the form at start. See [The record's hosts](#the-records-hosts). |
| `zone_cache_ttl` | `1m` | How long the registry keeps the DNS provider's answer about whether a zone exists, positive or negative, as a duration such as `30s`. See [Managed zones](#managed-zones). |
| `resume_interval` | `1m` | The time between two runs of the resume pending process, which retries the log entries the pending-entry journal holds and writes the warning lines, as a duration such as `30s`; a negative one fails the start. Each acknowledged submit is appended at once, not on this interval. See [The `tlog` block](#the-tlog-block). |
| `log_format` | `json` | How the server writes its log to standard error: `json`, one JSON object per line, or `text`, one line of `key=value` pairs. Any other value fails the start naming the field. The no-file profile writes JSON. The start line names the format as `log_format`. See [Failures in the log](#failures-in-the-log). |
| `max_request_bytes` | `1048576` (1 MiB) | The largest request body, in bytes, on every route. `0` means the default; a negative value fails the start. See [Request size](#request-size). |
| `store` | the sqlite plugin | The registry's store. See [Blocks](#blocks). |
| `auth` | none: every `/v2` request is refused | The server's authenticator, which establishes who a `/v2` request comes from. See [Blocks](#blocks). |
| `signer` | the file plugin | The entity key, which signs every record. See [Blocks](#blocks). |
| `dns` | the memory plugin holding `zone` | The registry's DNS provider, which says which zones exist and publishes the records. See [Blocks](#blocks). |
| `tlog` | the tessera plugin | The transparency log. See [Blocks](#blocks). |
| `events` | the log plugin | Where the event of every transition goes. See [The `events` block](#the-events-block). |

## Without a file

With no `--config`, the server runs the local profile: the `listen` and `data` fields at their defaults, the zone `test` with `registry.test` as the entity and `https://test` as the external URL, the sqlite plugin at `:memory:`, the anonymous authenticator, the memory signer, the memory DNS provider holding `test`, and the tessera log on a directory under the system's temporary directory with both of its keys generated in memory, named in the start lines and removed at exit. Nothing survives exit, and no request needs a credential. The container image starts in this profile, and the conformance workflow's first run uses it.

## Managed zones

The DNS provider is the source of truth for zones: a zone exists when the provider holds it, and the server keeps no list of its own. `POST /v2/agent` requires an `fqdn` and asks the provider about the name itself and then each of its parents, longest first, until one is held; that zone is the agent's, so a name that is itself a held zone registers at the zone apex, and a name at or under no held zone is refused with `domain_outside_zone`. The walk goes down to the top-level label; the server keeps no list of public suffixes, so a provider that holds `test` makes `agent.example.test` a name, which is how the local profile works. The provider's answers are kept for `zone_cache_ttl`, a minute unless the file says otherwise, positive and negative. A burst of refused names therefore asks the provider once per zone, and a zone added after a refusal is seen after the entry expires. A test profile sets it to a second or less; under a millisecond an answer is gone by the next request. The cache holds the thousand zones asked about most recently. The `zone` setting names one zone the provider must hold, and the server fails the start when it does not; a caller that wants a random name generates the label under a zone it knows.

Two names are never agents, whatever zone covers them: the `entity`, whose host serves the entity key document, and the host of `external_url`, which serves the API. The server routes a request by its host, and an agent there would take those documents' place, so both are refused with `domain_reserved`. The local profile has the API on its zone, `https://test`, so there `test` is refused while the apex of a second held zone is not. An agent at an apex also needs the host of `external_url` to be an IP literal. A name there would put a `CNAME` beside the zone's SOA and NS, which DNS forbids (RFC 1034, section 3.6.2), so that registration is refused with `apex_needs_address`. Publishing the TXT record alone was the alternative; it would leave a name that does not resolve.

The zone and the entity are DNS names; the loader does not check them, the server normalises them at start and fails on one that is not a name.

A file must name its zone. There is no default, for the same reason the `store` block's default is a file: a file means a deployment, and a deployment does not register agents under a zone it never chose. The local profile uses `test`, the top-level domain reserved for testing (RFC 6761), under which nothing resolves on the public Internet.

The entity is who answers for the agents: the `gi` tag of their records, and the host of the entity key. It defaults to the zone, so one name serves both; an operator whose organisation's name differs from the zone it hands out agents under, such as `example.com` over `agents.example.com`, sets it. The entity needs at least two labels, since dnsid-go refuses a record whose `gi` is a bare top-level domain; that is why the local profile's entity is `registry.test` rather than its zone. There is one entity, and one entity key, for every zone the registry publishes into.

## The record's hosts

Every agent's `_dnsid` record names four documents by URL, and the server derives their hosts from three settings: the operational key (`ku`) is on the agent's own name, the entity key (`ek`) is on the `entity`, and the status document (`su`) and the log (`lr`) are on the `external_url`. An operator who sets only `zone` gets them all on the zone, which then has to be the host the API is reached at. An operator whose API is on another name, such as `registry.example.com`, sets `external_url` to that origin, so `su` and `lr` point where the documents are served. The entity key is served on every host that reaches the API, so the entity's name has to reach the server too. One ingress in front of every name is the simplest way.

## The log

Every record's `lr` names this server's transparency log by its scope and its URL, `external_url` plus `/tlog`. The log's origin is the host and path of that URL, so `https://registry.example.com` gives `registry.example.com/tlog`. The origin is the first line of every checkpoint and the name of the log key. The scope is the `tlog` block's `scope`. The default, `public`, means that a relying party verifies the log with its default trust rules, which require `https`. `testnet` and `private-<name>` are for logs that a relying party trusts by explicit configuration, and dnsid-go accepts `http` under them. The server generates the log key and the witness key into the data directory on first start and names them for the origin. If `external_url` changes later, the next start fails and names both origins, because a verifier rejects a log signed under another name. For more information, see [The `tlog` block](#the-tlog-block).

## The address record

An agent's records are published into its zone through the DNS provider after its ISSUANCE entry is in the pending-entry journal, and withdrawn after it is retired or revoked. Registration writes nothing to DNS. The resume pending process writes what the stored state calls for, the records or none, after the store moves and before the log walk. It repeats the write on every run until the provider takes it, and no store transaction calls the provider. A provider failure is logged on the entry's warning line and never fails a submit, a revoke or a retire. The status route's `dns` reports where the records stand: `none` before anything is written, `pending` until the resume pending process has finished the agent's entries and its DNS write, then `published` or `withdrawn`.

Two records go under the name: the signed `_dnsid` TXT record at `_dnsid.<fqdn>`, and the address record at `<fqdn>` itself, an `A` or `AAAA` when the external URL's host is an IP literal and a `CNAME` when it is a name, both with a TTL of five minutes. The address record is what makes a name under a zone the registry has just started holding resolve to the front end that serves the agent's documents, with nothing added by hand. Its target is the host of `external_url`: the one front end that reaches the API is where the agents' names go too, since the server serves each agent's operational key document on the agent's own name. An operator who needs an `A` record rather than a `CNAME`, as a name at a zone apex does, gives `external_url` an IP literal, `https://192.0.2.10`, which dnsid-go accepts in `su`. For an agent at a zone apex the `A` or `AAAA` sits beside the zone's SOA and NS, where a `CNAME` cannot, so an external URL whose host is a name refuses the apex (see [Managed zones](#managed-zones)).

## Certificates for agent hosts

Every agent's operational key is served over HTTPS on the agent's own name, and agents register at any depth under any zone the DNS provider holds, so the proxy in front of the server needs a certificate for each new name with nothing done by hand. The container does not terminate TLS. The documented setup puts an unmodified [Caddy](https://caddyserver.com/) in front of it, which gets each agent's certificate on demand ([ADR 0010](adr/0010-agent-host-certificates-from-caddy.md)). The reference Caddyfile is [`deploy/caddy/Caddyfile`](../deploy/caddy/Caddyfile). Mount it at `/etc/caddy/Caddyfile` and set it through the environment:

| Variable | Default | Meaning |
|---|---|---|
| `DNSID_HOSTS` | required | The entity and the host of `external_url`, separated by a space, such as `example.com registry.example.com`. They are ordinary sites, with certificates from the start. |
| `DNSID_ACME_EMAIL` | required | The ACME account's email. Caddy falls back to ZeroSSL after Let's Encrypt only when an email is set, so the Caddyfile does not start without one. |
| `DNSID_SERVER` | `dnsid-server:8080` | The server's internal address, which Caddy proxies to and asks before it orders a certificate. |
| `DNSID_CADDY_OPTIONS` | empty | More [global options](https://caddyserver.com/docs/caddyfile/options), one per line, such as `default_sni`, described later in this section. |

Every other name that reaches Caddy is an agent's, and Caddy gets its certificate on the first TLS handshake that asks for it. Before it orders one, it calls the ask route, `GET /tls-ask?domain=<name>` on `DNSID_SERVER`. The route answers 200 for an ACTIVE agent's name, the entity and the host of `external_url`, and 404 `not_found` for any other name. Caddy orders nothing on a 404. It asks again before each renewal, so the certificate of an agent that is retired or revoked is not renewed and lapses within its lifetime. The first verifier of a new agent waits a few seconds while the certificate is issued.

- Only Caddy reaches the ask route: it calls it on the internal address, and every public site in the Caddyfile answers its path 404. Publish Caddy's ports, never the server's.
- Caddy needs ports 80 and 443 open to the internet, for the CA's HTTP-01 and TLS-ALPN-01 challenges.
- Caddy keeps its certificates and its ACME account under `/data`; mount a volume there. A Caddy that starts without it orders every certificate again.
- Caddy uses its default CAs, Let's Encrypt and then ZeroSSL. Another CA, or other challenge options, are Caddy's [issuer settings](https://caddyserver.com/docs/caddyfile/options#acme-ca); `local_certs` in `DNSID_CADDY_OPTIONS` gives every site a certificate from Caddy's own CA, as the compose stack does.
- Each agent has a certificate of its own, so Let's Encrypt's limit of 50 new certificates per registered domain per week bounds how fast new agents can be added (ADR 0010).
- When the host of `external_url` is an IP literal, as an agent at a zone apex needs, a client fetching `su` or `lr` sends no server name, and Caddy then looks the certificate up by its own local address. Behind NAT, or a container's published port, that is not the URL's address, so set `default_sni <address>` in `DNSID_CADDY_OPTIONS`.

For high availability, the server restarts elsewhere on the Postgres store (#270) under the single-writer lock (#276), and `DNSID_SERVER` reaches whichever instance is the writer, through the same internal name or load balancer as the API. Run one Caddy with a persistent volume, or several that [share storage](https://caddyserver.com/docs/caddyfile/options#storage), which then coordinate certificate management as a cluster.

## Request size

The server reads no more than `max_request_bytes` of any request body, with Go's `http.MaxBytesHandler`. An authenticated `/v2` request whose body is larger is answered 413 `request_too_large`, with or without a `Content-Length`; a request that fails authentication is answered 401 before its body is read. The API document does not declare 413, so a client generated from it sees it as an undeclared status.

The server has no rate limit: the proxy or load balancer in front of it, which already terminates TLS, is where to limit how often a client may call.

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
| Closing the log, the journal or the store at shutdown failed | ERROR `closing the log`, `closing the journal` or `closing the store` | `error` | The data volume, or the `postgres` store's database. |

A JSON line looks like this:

```json
{"time":"2026-11-09T10:00:00.123456789Z","level":"WARN","msg":"a failure occurred while attempting a log entry","fqdn":"alice.agents.example.com","seq":0,"type":"ISSUANCE","error":"..."}
```

`GET /health` answers 200 whatever the log says: it is liveness only, and the server keeps accepting submits while the log or the DNS provider fails.

## Metrics

`GET /metrics` serves the server's metrics in Prometheus's text exposition format, on the one port. It needs a principal as `/v2` does, and the user role is enough: either token under the `token` plugin, anyone under `anonymous`, and no one with no `auth` block. Nothing configures it. Every metric counts what passes through the server or the registry; none is read from the log or the store. No label takes an agent's name, a request path, a token or an error message, so the set of series is bounded.

| Name | Type | Labels | What it counts | What to look at |
|---|---|---|---|---|
| `http_requests_total` | counter | `method`, `route`, `status_code` | Every request answered, the `request failed` line's 500 and 503 among them under their `status_code`. `route` is the pattern that served the request, such as `/v2/agent/{fqdn}/status` or `/tlog/checkpoint`, or `unmatched` for a request no pattern served: a 404, a 405 from the mux, a 401, a 500 from the host router or the authenticator, or a `CONNECT`. On an agent's host every path but the key document is `/`. A method outside `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS` is `other`. | A rising rate of 500 or 503, the codes the `request failed` line explains; a 501 is a route no step has landed. |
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

- The `name` field selects the plugin. An unknown name fails the start and lists the names this binary knows: `unknown store.name "mysql" (known: postgres, sqlite)`. A block without a `name` selects the part's default plugin, where the part has one; the `auth` part has none.
- The `config` field is a map that the loader hands to the plugin without reading it. A key the plugin does not declare fails the start with the key named. A block can leave `config` out when the plugin's defaults are what the operator wants.

### The `store` block

| Plugin | `config` keys | Default |
|---|---|---|
| `sqlite` | `path`: the database file, or `:memory:` | `registry.db` under `data` |
| `postgres` | `connection`, a [secret](#secrets): the database, as a libpq connection string or URL | none: `connection` is required |

A file with no `store` block runs sqlite on `registry.db` under `data`. This differs from the no-file profile on purpose: a file means a deployment, and a deployment keeps its store.

The `postgres` plugin keeps the agents in a Postgres database, so you can replicate and back them up apart from the server's volume. The journal, the keys and the log stay under `data`. At its first start on an empty database it creates its tables, `agents` and `metastate`, and refuses a database whose schema is at another version. Run only one server against a database; the store does not enforce this (#276). The connection string follows libpq's: a value it leaves out, the password included, comes from the `PG*` environment variables or `~/.pgpass`. `connection` is a [secret](#secrets), so a string that carries the password, such as a platform's `DATABASE_URL`, can come from a variable or a mounted file instead:

```yaml
store:
  name: postgres
  config:
    connection: postgres://dnsid@db.example.test:5432/dnsid?sslmode=verify-full   # PGPASSWORD holds the password
```

```yaml
store:
  name: postgres
  config:
    connection: { env: DATABASE_URL }
```

An error that names the database, such as a failed connection, gives its user and database, never the password.

A store written before #194 is not supported. Its chain heads lack `entry_hash` and `ts`, so the status route answers an empty `entry_hash` for them; nothing refuses the store at start.

### The `auth` block

| Plugin | `config` keys | Default |
|---|---|---|
| `anonymous` | none | |
| `token` | none | `admin.token` and `api.token` under `data` |

The authenticator establishes the principal of every request under `/v2` and of every request to `/metrics`, which needs a principal as `/v2` does; `/health`, `/version` and `/openapi.json` need none. A request without a principal is answered `401` with the error code `unauthorized`, and one whose principal's role the route does not allow `403` with `forbidden`. The admin role reaches every route and the user role every route but those that need admin; no route needs admin yet, and reject (#48) will be the first.

A file with no `auth` block configures no authenticator, and the server refuses every `/v2` request. This is the deployment default, for the same reason the `store` block's default is a file: a file means a deployment, and a deployment does not accept anonymous callers by omission. A block with `config` but no `name` fails the start.

The `anonymous` plugin accepts every request as the principal named `anonymous`, with role `admin`, so anyone who can reach the server has the whole of the API. It is what the no-file profile runs, and `serve` logs a warning at start whenever it is selected. Select it in a file only behind something that has already decided who can reach the server.

The `token` plugin holds two tokens, each in a file under `data`: the admin token in `admin.token` and the user token in `api.token`. A request whose `Authorization` header is `Bearer` and one of them reaches the API as the principal named `admin` with role `admin`, or named `user` with role `user`; any other request is answered `401`. At a start where either file is missing, the plugin generates it with mode `0600`: 160 random bits as 32 lowercase base32 characters in groups of four joined by dashes, such as `abcd-efgh-ijkl-mnop-qrst-uvwx-yz23-4567`. The start logs the path of each file it generated and never a token; read the token from the file. An operator may write their own token into a file instead, of at least 32 characters; whitespace around it is ignored.

At every start the plugin reads both files and keeps only the SHA-256 of each token. The start fails, naming the file, when a file's mode lets group or other access it, when a file cannot be read, is larger than 4096 bytes or holds fewer than 32 characters, and when both files hold the same token. Fix a mode with `chmod 600`; the plugin never changes a mode and never replaces a file it found. To replace a token, delete its file and restart, and the server generates a new one. The tokens are stored unencrypted, and `serve` logs a warning saying so at every start. The files are as secret as `entity.jwk` beside them: back them up with the store, or plan to replace both tokens when the volume is restored without them. The conformance workflow's [sqlite profile](../.github/conformance/sqlite.yaml) selects this plugin.

### The `signer` block

| Plugin | `config` keys | Default |
|---|---|---|
| `file` | `path`: the key file | `entity.jwk` under `data` |

The signer holds the entity key: the Ed25519 key that signs every record this registry publishes and whose public half is the entity key document. A file with no `signer` block runs the `file` plugin. It reads the private key from its file at start and, when there is no file, generates one and writes it there with mode `0600`. The file is a private JWK (`kty` OKP, `crv` Ed25519, `x`, `d`, and the `kid` and `alg` the document serves), so the same key signs across restarts. A file that is not such a key fails the start rather than being replaced. Back the file up with the store: a registry that loses its entity key starts with a new one, and every record signed with the old key stops verifying until it is signed again. A key that leaks lets anyone sign records in the entity's name. The key is stored unencrypted, and `serve` logs a warning saying so at every start; protect the data volume, or [write a signer plugin](plugins.md) that keeps the key elsewhere. At start the registry has the signer sign a probe, and refuses to start when it cannot or when the signature does not verify against the key it serves.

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
| `tessera` | `dir`: the log's directory; `key`: the log key file; `witness_key`: the witness key file; `scope`: the scope every record's `lr` names the log under, `public`, `testnet` or `private-<name>` as dnsid-go reads it, checked at start | `log`, `log.key` and `log-witness.key` under `data`; `public` |

The log is a C2SP tiled transparency log on tessera's posix driver. The checkpoint, the tiles and the entry bundles are files under `dir`, and only this server writes them. A file with no `tlog` block, and the no-file profile, run the `tessera` plugin, which is the only one. The block is called `tlog` so that `log` stays free for the server's own logging.

The plugin is named for the library that writes the log, as `sqlite` is. Tessera's other storage drivers and settings, such as witnesses, become keys under this block when the server surfaces them. A log written by another library, such as the `sumdb/tlog` package of the Go module checksum database, is a separate plugin. The scope belongs to the plugin because a log run elsewhere reports its own.

Each key file holds one note signing key on one line, `PRIVATE+KEY+<name>+<hash>+<key>`, which is the format tessera and dnsid-go read. The log key is named for the origin and signs every checkpoint. The witness key is named `witness.<origin>` and cosigns the checkpoint each time it is served, adding the time of the read that a relying party's freshness rule checks. The server generates each file with mode `0600` when it is missing and reads it back on later starts. A file that is not a note signing key fails the start and is left in place. A key named for another origin does the same, and the error names both origins.

The top-level `resume_interval` controls the background recovery pass. The SQLite `journal.db` holds an ordered queue per agent, preserving each entry's exact signed bytes until the store holds its move and chain head and DNS matches the store. Submission acceptance writes the journal without contacting the log, then answers 202. It records `from_size` from the highest log size the registry has observed, or zero before any observation; a successor also respects its predecessor's bound. Each pass looks for the exact bytes from that durable bound and appends only when not found. Retries never advance the bound. A stale cache, especially for a new registry using an existing shared log, can require a scan long enough to exceed the log timeout. Completion waits for checkpoint inclusion, not merely append acceptance. A failure keeps the row, its bound and bytes. An unresolved attempt can produce another identical leaf; the method applies its logical event once. Log work is bounded to five seconds per agent. Runs do not overlap. Storage writes and DNS provider calls that never return cannot be cancelled by the log timeout. While a run waits, the gauge `dnsid_resume_pending_last_run_timestamp_seconds` stops advancing and each `resume_interval` writes `the resume pending process is still running`. The journal's exclusive lock prevents two servers using one volume. Each failed attempt writes `a failure occurred while attempting a log entry`; [Failures in the log](#failures-in-the-log) lists the failure messages. A pending entry is logged as `WARN pending log entry fqdn=<name> seq=<sequence> type=<type> age=<age> attempts=<count> last_error=<message>`. The no-file profile uses an in-memory journal.

The journal keeps the highest completed log index. At startup, before listening, the server requires the plugin's readable log size to cover that index. A smaller size fails startup with `highest_index=<n> log_size=<m>`; check log availability and backup consistency. The local plugin reports integrated size, including entries not yet covered by a checkpoint. A journal with no completed entry skips this check.

Back up the key files and `journal.db` with the store, and restore them together. Take the copies at one moment, with the server stopped or from a filesystem snapshot: copies taken one after another from a running server can disagree. A journal restored out of step with the log can, in rare cases, finish an entry the restored log no longer holds. The start-up check catches a log older than the entries the journal finished, but not every such case. A server that loses its log key starts a new log that no existing `lr` matches, and anyone who holds a leaked log key can sign checkpoints in the log's name. The log's policy document, which a relying party builds its trust from, lists the log key, the witness key and a quorum of that one witness. Independent witnesses are a later step of the implementation plan.

```yaml
tlog:
  name: tessera
  config:
    dir: /data/log
    scope: public
```

### The `events` block

| Plugin | `config` keys | Default |
|---|---|---|
| `log` | none | |
| `none` | none | |

Every transition of an agent has an event, registration included: `CREATED` for the registration, `ACTIVE` for activation, `REVOKED` and `RETIRED`, and `CANCELLED` for a cancel, which deletes the agent and so names no state entered. The registry hands each one to the plugin this block selects after the transition or the delete commits, so an event always describes a change that happened. The server stores no events, and no route serves them (ADR 0006). The transparency log keeps the signed history a relying party reads.

The `log` plugin writes one line per event to the server's log, beside the start line, in the format `log_format` selects. A file with no `events` block, and the no-file profile, run it. The line's `msg` is `event` and the type, and its keys are the agent, the two spec states, the time, and the revocation reason when the transition has one:

```json
{"time":"2026-10-27T10:00:00.012345678Z","level":"INFO","msg":"event CREATED","agent":"alice.agents.example.com","from":"PENDING","to":"PROVISIONING","at":"2026-10-27T10:00:00Z"}
{"time":"2026-10-27T10:05:00.012345678Z","level":"INFO","msg":"event ACTIVE","agent":"alice.agents.example.com","from":"PROVISIONING","to":"ACTIVE","at":"2026-10-27T10:05:00Z"}
```

The `none` plugin drops every event. An event is lost if the server stops between the commit and the call to the plugin. A plugin that must see every transition reads the transparency log as well. Two transitions of one agent close together can reach the plugin in either order; each line's `from`, `to` and `at` give the order.

```yaml
events:
  name: log
```

### Serve the zones locally

`compose.yaml` at the repository root runs the server beside CoreDNS and Caddy, for a developer's machine and the conformance workflow. The server runs [`dev/config.yaml`](../dev/config.yaml): the zone `test` with `https://127.0.0.1` as the external URL, so each agent's name gets an `A` record for this machine, and the `zonefile` plugin writing under the `/data` volume. CoreDNS mounts the same volume read-only and runs [`dev/Corefile`](../dev/Corefile), which loads every `db.*` file under `/data/zones` and picks up a new or changed one within two seconds. It answers the entity, `registry.test`, with this machine and forwards every other name, so one resolver serves the whole machine. Caddy runs the reference Caddyfile (see [Certificates for agent hosts](#certificates-for-agent-hosts)) with `local_certs` and `default_sni 127.0.0.1`, on `127.0.0.1:443`, so every URL in an agent's record is served over HTTPS with a certificate from Caddy's own CA; its root is `/data/caddy/pki/authorities/local/root.crt` in the `caddy` container. `make up` builds the image and starts all three; `make down` stops them and keeps the volumes, and `docker compose down -v` starts over. A server started on a volume that an earlier build wrote, when the store still had migration steps, fails with the store's schema error; to clear the volume, run `docker compose down -v`. `make up CONFORMANCE=1` also runs the conformance suite against the stack over HTTPS, trusting Caddy's root, with the apex scenario on the second zone the profile holds, `apex.example.test`, and `TUI=1` beside it steps through the run.

```sh
make up
dig @127.0.0.1 -p 15353 test SOA                   # the zone the server created
dig @127.0.0.1 -p 15353 _dnsid.agent.test TXT      # an agent's record, once one is registered
dig @127.0.0.1 -p 15353 agent.test A               # its address record, the external URL's host
docker compose logs coredns                       # every query CoreDNS answered
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt bin/caddy-root.crt
SSL_CERT_FILE=bin/caddy-root.crt go run ./cmd/dnsid-conformance --base-url https://127.0.0.1 --resolver 127.0.0.1:15353   # every suite, the spec suite through CoreDNS
```

The API is also on `127.0.0.1:8080` over plain HTTP, and the resolver on `127.0.0.1:15353`, not 5353, which a machine's multicast DNS responder usually holds; `DNSID_PORT` and `DNSID_DNS_PORT` move them. Caddy needs `127.0.0.1:443` free, since the agents' URLs name no port, so only one stack runs on a machine at a time.

## Secrets

Each plugin table marks a setting that may hold a secret, such as the `postgres` store's `connection`. A secret setting takes one of three forms:

| Form | Value | Use for |
|---|---|---|
| `{ file: /run/secrets/pg }` | The file's contents, less one trailing newline or CRLF | A Docker or Kubernetes secret mount |
| `{ env: DATABASE_URL }` | The environment variable's value; set but empty is an empty value | A local run, or a platform that sets the variable |
| A plain value | The value as written | A value with no secret in it |

The server resolves each secret setting when it starts. A missing file or an unset variable fails the start, and the error names the file or the variable. The server never prints a secret's value in its log or its errors. Keep anything secret out of the file itself: use `file` or `env`.

The loader expands nothing else from the environment: `${NAME}` in the file is text. A client library with its own credential chain, such as the AWS SDK, is given nothing in the file and finds its credentials the way it always does; the `postgres` store's driver reads `PGPASSWORD` or `~/.pgpass` this way.

## Run the container with a file

The image contains no file. Mount one and name it with `DNSID_CONFIG`:

```bash
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/dnsid.yaml:/etc/dnsid/config.yaml:ro" \
  -e DNSID_CONFIG=/etc/dnsid/config.yaml \
  -v dnsid-data:/data \
  dnsid-server:dev
```

The server runs as user `10001`, which owns `/data` in the image, so a new named volume starts writable by it. A host directory mounted at `/data`, or a volume an older image wrote as root, must be owned by that user: run `chown -R 10001:10001` on it before the start. Otherwise the start fails with sqlite's error `attempt to write a readonly database`.

CI mounts [.github/conformance/sqlite.yaml](../.github/conformance/sqlite.yaml) this way to run the conformance suites against the sqlite plugin on the `/data` volume. The script `scripts/conformance-image.sh` does the mounting when `DNSID_CONFORMANCE_CONFIG` names a file.
