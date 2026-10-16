# Configuration

How an operator configures the server. The decision behind the shape is [ADR 0003](adr/0003-configuration-file-per-plugin.md); how to add a plugin is in [plugins.md](plugins.md).

## The file

The server reads one YAML file, named by `--config` or `DNSID_CONFIG`. `--listen` and `--config` are the only flags of `serve`; everything else is in the file. `--listen` (or `DNSID_LISTEN`) overrides the file's `listen` when set.

```yaml
listen: :8080
data: /data
store:
  name: sqlite
  config:
    path: /data/registry.db
```

The top level is closed: a field not listed below fails the start with the field named, so a misspelt key cannot fall back to a default unnoticed.

| Field | Default | Meaning |
|---|---|---|
| `listen` | `:8080` | The address the HTTP server binds. Every interface, because the container does not terminate TLS and sits behind the operator's ingress. |
| `data` | `/data` | The directory on the persistent volume for the store, the log and key material. The container has one volume, at `/data`. |
| `store` | the sqlite plugin | The registry's store. A block, as below. |

Later steps add `zone`, `entity`, `dns`, `auth`, `signer` and `log` as they land; each is refused until then.

## Without a file

With no `--config` the server runs the local profile: `listen` and `data` at their defaults and the sqlite plugin at `:memory:`. Nothing is written and nothing survives exit. This is the profile the container image starts in, and the one the conformance runner and the SDK examples target on a laptop.

## Blocks

Each replaceable part is one block with two fields.

```yaml
store:
  name: sqlite        # which plugin
  config:             # that plugin's settings, which only the plugin reads
    path: /data/registry.db
```

- `name` selects the plugin. An unknown name fails the start listing the names this binary knows: `unknown store.name "postgres" (known: sqlite)`. A block without a `name` selects the part's default plugin.
- `config` is a map the loader hands to the plugin without reading it. A key the plugin does not declare fails the start with the key named. A block may leave `config` out when the plugin's defaults are what the operator wants.

### `store`

| Plugin | `config` | Default |
|---|---|---|
| `sqlite` | `path`: the database file, or `:memory:` | `registry.db` under `data` |

A file with no `store` block runs sqlite on `registry.db` under `data`. The difference from the no-file profile is intended: a file means a deployment, and a deployment keeps its store.

## Environment references

A string value may contain `${NAME}`, which the loader replaces with the environment variable `NAME` before anything reads the file. A secret stays in the environment and the file can be committed.

```yaml
store:
  name: postgres
  config:
    dsn: postgres://dnsid:${PGPASSWORD}@db/dnsid
```

- References are expanded in every string value: the top-level fields, a block's `name`, and any value inside `config`, however deeply nested.
- An unset variable fails the start, naming the variable. An empty variable is a value, not an error.
- Only `${NAME}` is a reference, where `NAME` is a shell identifier. A bare `$NAME` is left as it is.
- A value is typed when the file is parsed, before expansion, so a reference is always a string. `port: ${PGPORT}` reaches a plugin as the string `"5432"` and fails to decode into an integer field. Give a numeric field a literal, or let the plugin declare the field as a string.
- A plugin's client library that has its own credential chain, as the AWS SDK does, is given nothing in the file and finds its credentials the way it always does.

## Running the container with a file

The image has no file inside it. Mount one and name it:

```bash
docker run --rm -p 8080:8080 \
  -v "$PWD/dnsid.yaml:/etc/dnsid/config.yaml:ro" \
  -e DNSID_CONFIG=/etc/dnsid/config.yaml \
  -v dnsid-data:/data \
  dnsid-server:dev
```

[.github/conformance/sqlite.yaml](../.github/conformance/sqlite.yaml) is the file CI mounts to run the conformance suites against the sqlite plugin on the `/data` volume; `scripts/conformance-image.sh` does the mounting when `DNSID_CONFORMANCE_CONFIG` names a file.
