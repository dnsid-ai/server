# Plugins

How to add an implementation of one of the server's replaceable parts, so that an operator selects it with a `name` and a `config` block in the configuration file and nothing else changes. The operator's side is [configuration.md](configuration.md); the decision is [ADR 0003](adr/0003-configuration-file-per-plugin.md).

## The parts and the shape

A replaceable part is an interface defined in the package that consumes it, with a working default, so the server runs with nothing configured. [surface.md](surface.md) lists them. Today the `Store` is the only part wired through the file; `DNSProvider`, `Authenticator`, the signer and the log follow as their steps in the [implementation plan](implementation-plan.md) land, each the same way.

A plugin is one implementation of a part. It is three things:

1. A package that implements the interface and isolates the plugin's dependency.
2. An exported `Config` struct in that package, with YAML tags, that holds every setting the operator can give it.
3. One entry in the table for that part in `cmd/dnsid-server`, from the plugin's name to a constructor.

There is no registration from `init`, no interface a plugin must satisfy beyond the part's own, and no YAML in the plugin's package. `main` is the only package that knows every plugin, so the tables live there, and `main` decodes each block, so a plugin declares its settings and never parses them.

## 1. Implement the part

Make a package named for what it is, one level deep, importing only the package that defines the interface and the plugin's own dependency: `sqlite` imports `registry` and the driver; `dnsprovider/route53` will import `registry` and the AWS SDK and be the only package that does. The package knows nothing about `server`, `config` or `main`.

Pass the part's contract test. For a `Store` that is `storetest.Run`, which drives any `Store` through what `registry` relies on; a store test file calls it once per way the store can be opened. A part gets its contract test before its second implementation does, as the plan orders them.

## 2. Export a `Config` struct

The struct is the plugin's half of the file: one field per setting, with a `yaml` tag giving the key the operator writes. The sqlite plugin's is the whole of it today:

```go
// Config is the sqlite block of the configuration file (ADR 0003). The
// composition root decodes the block into it and passes Path to Open.
type Config struct {
	// Path is the database file, or Memory. Empty means a file named by
	// the composition root under the data directory.
	Path string `yaml:"path"`
}
```

- Use lowercase, underscore-separated keys: `path`, `hosted_zone_id`, `busy_timeout`.
- Make the zero value mean the default, and say what the default is in the field's comment. The comment is the operator's reference until the block is listed in [configuration.md](configuration.md), which it should be in the same pull request.
- A secret is a plain string field. The operator writes `${NAME}` and the loader has already replaced it by the time the struct is filled. A client library with its own credential chain, as the AWS SDK has, gets no field at all.
- A field the operator may give as a reference must be a string: the loader types a value when it parses the file, before expansion, so `${NAME}` always arrives as a string.
- Do not import a YAML library. The struct's tags are read by `config`, which is the one package that does.

The constructor the package exports takes what it needs as ordinary arguments, `sqlite.Open(path)`, not the `Config`; the table entry in `main` bridges the two. That keeps the package usable by a program that never reads a file.

## 3. Add the table entry

Each part has a table in `cmd/dnsid-server/plugins.go` from name to constructor. The constructor gets the block and the data directory, decodes the block into the plugin's `Config`, applies the defaults that depend on the server's own settings, and opens the plugin:

```go
var stores = map[string]storeConstructor{
	"sqlite": openSQLite,
}

func openSQLite(plugin config.Plugin, dataDir string) (store, error) {
	var c sqlite.Config
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return sqlite.Open(cmp.Or(c.Path, filepath.Join(dataDir, sqliteFile)))
}
```

`Plugin.Decode` refuses a key the struct does not declare, so a misspelt setting fails the start with the key named. The error an unknown name produces lists the table's keys, so the entry is all a new name needs.

The constructor returns the part's interface plus `io.Closer`: `serve` closes the plugin on shutdown, and the compiler refuses an entry whose store cannot be closed, so a connection pool or file handle is never leaked by omission. `Close` is required by the table and not by `registry.Store` because the registry never owns the store's lifecycle and a transaction handle must not carry a `Close`. A plugin with nothing to release satisfies it with one line:

```go
func (s *Store) Close() error { return nil }
```

The name is the operator's contract with the plugin. It is lowercase, short and stable: `sqlite`, `postgres`, `route53`, `namecom`. Renaming one is a breaking change, a minor bump before 1.0 with no shim.

## 4. Prove it and document it

- The plugin's package passes the part's contract test, at every way it can be opened.
- A `cmd/dnsid-server` test selects the plugin from a file and reaches health, as `TestServeWithSQLiteFile` does for sqlite.
- For a store, CI runs every conformance suite once per store profile: add a file under `.github/conformance/` selecting the plugin and a step in `.github/workflows/conformance.yml` that passes it as `DNSID_CONFORMANCE_CONFIG`. A part that needs a service, as a DNS provider does, gets a fake and the contract test instead.
- Add the plugin to the part's row in [surface.md](surface.md), its block to [configuration.md](configuration.md), and its package to the map in [architecture.md](architecture.md).
- `make notices` after adding the dependency; CI fails when `NOTICE.txt` is stale.

## A plugin outside this repository

A program that imports the module gets the same shape without a fork. It builds its own `main` with its own table and uses the same loader, so an operator configures its plugin with a name and a block in the same file:

```go
file, err := config.Load(path)
// ...
var c postgres.Config
if err := file.Store.Decode(&c); err != nil {
	return err
}
st, err := postgres.Open(c.DSN)
// ...
handler := server.New(server.Deps{ /* st, once Deps carries the store */ })
```

The program owns the table and the error for an unknown name, so it can carry every plugin shipped here beside its own by listing both. Nothing in this repository needs to know the plugin exists.
