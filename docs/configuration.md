# Configuration

The configuration file: the server's own fields, and the block that selects a plugin for each replaceable part. [ADR 0003](adr/0003-configuration-file-per-plugin.md) records why the file has this shape. To add a plugin, see [Add a plugin](plugins.md).

## The file

The server reads one YAML file, named by the `--config` flag or the `DNSID_CONFIG` variable. The `serve` command has two flags, `--config` and `--listen`; every other setting is in the file. When `--listen` or `DNSID_LISTEN` is set, it overrides the file's `listen` field.

```yaml
listen: :8080
data: /data
zone: agents.example.com
entity: example.com
base_url: https://registry.example.com
ingress: 192.0.2.10
store:
  name: sqlite
  config:
    path: /data/registry.db
auth:
  name: anonymous
signer:
  name: file
```

The top level is closed. A field that is not in the following table fails the start with the field named, so a misspelt key cannot fall back to a default unnoticed.

| Field | Default | Meaning |
|---|---|---|
| `listen` | `:8080` | The address the HTTP server binds. The default binds every interface, since the container does not terminate TLS and runs behind the operator's ingress. |
| `data` | `/data` | The directory on the persistent volume for the store, the log and key material. The container has one volume, at `/data`. |
| `zone` | required | The default managed zone: the one an agent that requested no name is named under. See [Managed zones](#managed-zones). |
| `entity` | the zone | The accountable entity, the `gi` of every record this registry publishes and the host of the entity key. |
| `base_url` | `https://<zone>` | The origin the operator serves the API at, such as `https://registry.example.com`: the host of every agent's status document and of the log, the `su` and `lr` of its record. An absolute `https` URL with a host and nothing else; `http` is refused, since the draft requires `su` over HTTPS and a relying party rejects a record without it. The loader takes any string, the server checks the form at start. See [The record's hosts](#the-records-hosts). |
| `ingress` | none | Where an agent's name resolves to: an IP address, which gives every agent an `A` (or `AAAA`) record at its name, or a DNS name, which gives a `CNAME`, published beside its `_dnsid` record so that a name under any zone the registry holds reaches the operator's ingress with no step by the operator. Left out, no address record is published and `serve` says so at start; an operator who serves the names some other way, such as by a wildcard record, leaves it out. See [The address record](#the-address-record). |
| `zone_cache_ttl` | `1m` | How long the registry keeps the DNS provider's answer about whether a zone exists, positive or negative, as a duration such as `30s`. See [Managed zones](#managed-zones). |
| `store` | the sqlite plugin | The registry's store. See [Blocks](#blocks). |
| `auth` | none: every `/api/v1` request is refused | The server's authenticator, which establishes who a `/api/v1` request comes from. See [Blocks](#blocks). |
| `signer` | the file plugin | The entity key, which signs every record. See [Blocks](#blocks). |
| `dns` | the memory plugin holding `zone` | The registry's DNS provider, which says which zones exist and publishes the records. See [Blocks](#blocks). |

A later step of the implementation plan adds `log`. Until a field lands, the loader refuses it.

## Without a file

With no `--config`, the server runs the local profile: the `listen` and `data` fields at their defaults, the zone `test` with `registry.test` as the entity, `https://test` as the base URL and `127.0.0.1` as the ingress, the sqlite plugin at `:memory:`, the anonymous authenticator, the memory signer and the memory DNS provider holding `test`. Nothing is written to disk, nothing survives exit, and no request needs a credential. The container image starts in this profile, and the conformance workflow's first run uses it.

## Managed zones

The DNS provider is the source of truth for zones: a zone exists when the provider holds it, and the server keeps no list of its own. `POST /api/v1/agent` with a `domain` walks the name's parents, longest first, and asks the provider for each until one is held; that zone is the agent's, and a name under no held zone is refused with `domain_outside_zone`. The walk goes down to the top-level label; the server keeps no list of public suffixes, so a provider that holds `test` makes `agent.example.test` a name, which is how the local profile works. The provider's answers are kept for `zone_cache_ttl`, a minute unless the file says otherwise, positive and negative. A burst of refused names therefore asks the provider once per zone, and a zone added after a refusal is seen after the entry expires. A test profile sets it to a second or less; under a millisecond an answer is gone by the next request. The cache holds the thousand zones asked about most recently. A request without a `domain` gets `<label>.<zone>`, so `zone` is the default for an agent that asked for no name and nothing more. The provider must hold it, and the server fails the start when it does not.

The zone and the entity are DNS names; the loader does not check them, the server normalises them at start and fails on one that is not a name.

A file must name its zone. There is no default, for the same reason the `store` block's default is a file: a file means a deployment, and a deployment does not register agents under a zone it never chose. The local profile uses `test`, the top-level domain reserved for testing (RFC 6761), under which nothing resolves on the public Internet.

The entity is who answers for the agents: the `gi` tag of their records, and the host of the entity key. It defaults to the zone, so one name serves both; an operator whose organisation's name differs from the zone it hands out agents under, such as `example.com` over `agents.example.com`, sets it. The entity needs at least two labels, since dnsid-go refuses a record whose `gi` is a bare top-level domain; that is why the local profile's entity is `registry.test` rather than its zone. There is one entity, and one entity key, for every zone the registry publishes into.

## The record's hosts

Every agent's `_dnsid` record names four documents by URL, and the server derives their hosts from three settings: the operational key (`ku`) is on the agent's own name, the entity key (`ek`) is on the `entity`, and the status document (`su`) and the log (`lr`) are on the `base_url`. An operator who sets only `zone` gets them all on the zone, which then has to be the host the API is reached at. An operator whose API is on another name, such as `registry.example.com`, sets `base_url` to that origin, so `su` and `lr` point where the documents are served. The entity key is served on every host that reaches the API, so the entity's name has to reach the server too. One ingress in front of every name is the simplest way.

## The address record

An agent's records are published into its zone through the DNS provider when it is registered, republished on every later transition and withdrawn when it is retired or revoked, inside the same store transaction as the transition, so the state the registry stores and the records in DNS change together or not at all. A registration whose records the provider refuses did not happen. The status route's `dns_published` follows from the state: true in PROVISIONING and ACTIVE, false otherwise.

Two records go under the name: the signed `_dnsid` TXT record at `_dnsid.<name>`, and the address record at `<name>` itself when `ingress` is set, an `A` for an IPv4 address, an `AAAA` for IPv6 or a `CNAME` for a DNS name, both with a TTL of five minutes. The address record is what makes a name under a zone the registry has just started holding resolve to the ingress that serves the agent's documents, with nothing added by hand. An operator whose nameserver already answers every name under the zone, with a wildcard record or otherwise, leaves `ingress` out and publishes the TXT record alone.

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

The authenticator establishes the principal of every request under `/api/v1`; `/health` and `/version` need none. A request without a principal is answered `401` with the error code `unauthorized`.

A file with no `auth` block configures no authenticator, and the server refuses every `/api/v1` request. This is the deployment default, for the same reason the `store` block's default is a file: a file means a deployment, and a deployment does not accept anonymous callers by omission. A block with `config` but no `name` fails the start.

The `anonymous` plugin accepts every request as the principal named `anonymous`, so anyone who can reach the server has the whole of the API. It is what the no-file profile runs, and `serve` logs a warning at start whenever it is selected. Select it in a file only behind something that has already decided who can reach the server, such as the conformance workflow's [sqlite profile](../.github/conformance/sqlite.yaml). The API key authenticator lands with slice 6 of the implementation plan.

### The `signer` block

| Plugin | `config` keys | Default |
|---|---|---|
| `file` | `path`: the key file | `entity.jwk` under `data` |
| `memory` | none | |

The signer holds the entity key: the Ed25519 key that signs every record this registry publishes and whose public half is the entity key document. A file with no `signer` block runs the `file` plugin. It reads the private key from its file at start and, when there is no file, generates one and writes it there with mode `0600`. The file is a private JWK (`kty` OKP, `crv` Ed25519, `x`, `d`, and the `kid` and `alg` the document serves), so the same key signs across restarts. A file that is not such a key fails the start rather than being replaced. Back the file up with the store: a registry that loses its entity key starts with a new one, and every record signed with the old key stops verifying until it is signed again. A key that leaks lets anyone sign records in the entity's name.

The `memory` plugin generates a key at start and keeps it in the process alone, so every start has a different key. It is what the no-file profile runs, since that profile writes nothing to disk.

### The `dns` block

| Plugin | `config` keys | Default |
|---|---|---|
| `memory` | `zones`: the zones the provider holds besides `zone` | no extra zones |
| `zonefile` | `dir`: the directory of the zone files; `zones`: the zones created at start besides `zone`; `nameserver`: the name in each zone's SOA and NS | `zones` under `data`; no extra zones; `ns.<zone>` |

The DNS provider says which zones exist and publishes each agent's records into its zone. The server never answers a DNS query itself: a nameserver the operator runs serves what the provider wrote. A file with no `dns` block, and the no-file profile, run the `memory` plugin holding `zone` alone.

The `memory` plugin keeps the zones and the records in the process, where nothing resolves them. It always holds `zone`, and `zones` lists the others, so an agent registers under a second zone with nothing else configured. It is for tests and the local profile, and `serve` logs a warning at start whenever it is selected, since a deployment running it publishes nowhere.

The `zonefile` plugin writes one zone file per zone under its directory, named `db.<zone>`, in the RFC 1035 master file format that BIND, NSD, Knot and CoreDNS's `file` and `auto` plugins load. A zone is held when its file exists. The plugin creates a file with an `SOA` and an `NS` for `zone` and each entry of `zones` at start, and a file the operator drops into the directory is a zone from the next request on. Every publish, update and remove rewrites the zone's file in one rename with the SOA serial advanced, which is what a nameserver reloads on. The plugin is meant for local testing beside such a server and owns its files: a line it did not write does not survive the next write. Give the nameserver the directory read-only; the server is the only writer under `data`.

```yaml
dns:
  name: zonefile
  config:
    zones: [other.example.test]
    nameserver: ns1.example.test
```

The providers that publish into hosted DNS land with slice 11 of the implementation plan.

### Serve the zones locally

`compose.yaml` at the repository root runs the server beside CoreDNS, for a developer's machine and the conformance workflow. The server runs [`dev/config.yaml`](../dev/config.yaml): the zone `test` with `127.0.0.1` as the ingress and the `zonefile` plugin writing under the `/data` volume. CoreDNS mounts the same volume read-only and runs [`dev/Corefile`](../dev/Corefile), which loads every `db.*` file under `/data/zones` and picks up a new or changed one within two seconds. It forwards every other name, so one resolver serves the whole machine. `make up` builds the image and starts both; `make down` stops them and keeps the volume, and `docker compose down -v` starts over.

```sh
make up
dig @127.0.0.1 -p 5353 test SOA                   # the zone the server created
dig @127.0.0.1 -p 5353 _dnsid.agent.test TXT      # an agent's record, once one is registered
dig @127.0.0.1 -p 5353 agent.test A               # its address record, pointing at the ingress
docker compose logs coredns                       # every query CoreDNS answered
go run ./cmd/dnsid-conformance --base-url http://127.0.0.1:8080
```

The API is on `127.0.0.1:8080` and the resolver on `127.0.0.1:5353`; `DNSID_PORT` and `DNSID_DNS_PORT` move them. The developer environment of step 12.1 adds a private CA and TLS in front of this stack.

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
