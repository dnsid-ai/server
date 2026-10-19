# Configuration

The configuration file: the server's own fields, the block that selects a plugin for each replaceable part, and environment references. [ADR 0003](adr/0003-configuration-file-per-plugin.md) records why the file has this shape. To add a plugin, see [Add a plugin](plugins.md).

## The file

The server reads one YAML file, named by the `--config` flag or the `DNSID_CONFIG` variable. The `serve` command has two flags, `--config` and `--listen`; every other setting is in the file. When `--listen` or `DNSID_LISTEN` is set, it overrides the file's `listen` field.

```yaml
listen: :8080
data: /data
zone: agents.example.com
entity: example.com
store:
  name: sqlite
  config:
    path: /data/registry.db
auth:
  name: anonymous
```

The top level is closed. A field that is not in the following table fails the start with the field named, so a misspelt key cannot fall back to a default unnoticed.

| Field | Default | Meaning |
|---|---|---|
| `listen` | `:8080` | The address the HTTP server binds. The default binds every interface, since the container does not terminate TLS and runs behind the operator's ingress. |
| `data` | `/data` | The directory on the persistent volume for the store, the log and key material. The container has one volume, at `/data`. |
| `zone` | required | The managed zone: the DNS zone every managed agent is named under. See [The managed zone](#the-managed-zone). |
| `entity` | the zone | The accountable entity, the `gi` of every record this registry publishes and the host of the entity key. |
| `store` | the sqlite plugin | The registry's store. See [Blocks](#blocks). |
| `auth` | none: every `/api/v1` request is refused | The server's authenticator, which establishes who a `/api/v1` request comes from. See [Blocks](#blocks). |

Later steps of the implementation plan add `dns`, `signer` and `log`. Until a field lands, the loader refuses it.

## Without a file

With no `--config`, the server runs the local profile: the `listen` and `data` fields at their defaults, the zone `test` with itself as the entity, the sqlite plugin at `:memory:` and the anonymous authenticator. Nothing is written to disk, nothing survives exit, and no request needs a credential. The container image starts in this profile, and the conformance workflow's first run uses it.

## The managed zone

A managed agent is named under the zone: `POST /api/v1/agent` assigns `<label>.<zone>` when the request names no `domain`, and accepts a `domain` under the zone when it does. A `domain` anywhere else is refused with `domain_outside_zone`. The zone and the entity are DNS names; the loader does not check them, the server normalises them at start and fails on one that is not a name.

A file must name its zone. There is no default, for the same reason the `store` block's default is a file: a file means a deployment, and a deployment does not register agents under a zone it never chose. The local profile uses `test`, the top-level domain reserved for testing (RFC 6761), under which nothing resolves on the public Internet.

The entity is who answers for the agents: the `gi` tag of their records, and the host of the entity key. It defaults to the zone, so one name serves both; an operator whose organisation's name differs from the zone it hands out agents under, such as `example.com` over `agents.example.com`, sets it.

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

## Environment references

A string value can contain `${NAME}`. The loader replaces it with the value of the environment variable `NAME` before anything reads the file, so a secret stays in the environment and the file can be committed.

```yaml
store:
  name: postgres
  config:
    dsn: postgres://dnsid:${PGPASSWORD}@db/dnsid
```

- The loader expands references in every string value: the top-level fields, a block's `name`, and any value inside `config`, however deeply nested.
- An unset variable fails the start with the variable named. An empty variable expands to the empty string.
- Only `${NAME}` is a reference, where `NAME` is a shell identifier. The loader leaves a bare `$NAME` as it is.
- The parser types a value before the loader expands it, so a reference is always a string. `port: ${PGPORT}` reaches the plugin as the string `"5432"` and fails to decode into an integer field. Give a numeric field a literal, or have the plugin declare the field as a string.
- A client library with its own credential chain, such as the AWS SDK, is given nothing in the file. It finds its credentials the way it always does.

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
