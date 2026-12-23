# Add a plugin

How to add an implementation of one of the server's replaceable parts. When you are done, an operator selects it with a `name` and a `config` block in the configuration file, and nothing else in the server changes. For the operator's side, see [Configuration](configuration.md). For the decision behind the shape, see [ADR 0003](adr/0003-configuration-file-per-plugin.md).

## What a plugin is

A replaceable part is an interface defined in the package that consumes it, with a working default, so the server runs with nothing configured. [Surface](surface.md) lists the parts. The `Store`, the `Authenticator`, the `EntitySigner`, the `DNSProvider`, the `TransparencyLog` and the `EventSink` are wired through the file.

A plugin is one implementation of a part. It consists of:

1. A package that implements the interface and isolates the plugin's dependency.
2. An exported `Config` struct in that package, with YAML tags, holding every setting the operator can give it.
3. One entry in the table for that part in `cmd/dnsid-server`, from the plugin's name to a constructor.

A plugin does not register itself from `init`, satisfies no interface beyond the part's own, the optional hooks under [Log through the server's logger](#log-through-the-servers-logger) and [Provide metrics](#provide-metrics), and the part's contract test's, if it has one. It contains no YAML handling. The `main` package is the only one that knows every plugin, so the tables live there, and it decodes each block, so a plugin declares its settings and never parses them.

## Implement the part

Make a package at `components/<part>/<plugin>`, named for what it is, beside the part's other plugins. The part's directory is named for its block in the configuration file: `store`, `signer`, `dns`, `tlog`, `auth`. What the part's plugins share is in `components/<part>`: the record-set check and name normalisation in `components/dns`, the Ed25519 signer in `components/signer`, the key files and the witness in `components/tlog`. Import that code instead of copying it from a neighbour. The package imports the package that defines the interface, the part's shared package and the plugin's own dependency, and nothing else of ours but `config` for a [secret setting](#export-a-config-struct). `components/store/sqlite` imports `registry` and the driver; `components/dns/zonefile` imports `registry`, `components/dns` and the DNS library and is the only package that imports the DNS library, as `components/dns/route53` will be for the AWS SDK. The package knows nothing about `main`, nor about `config` beyond `Secret`, nor about `server` unless it is an authenticator.

A plugin with no dependency of its own still gets a package under `components` when its part is laid out there: `components/dns/memory` isolates nothing. `components/signer/memory` is the local profile's signer and is in no plugin table, since a file selecting it would change the entity key at every restart. The event sink is not laid out under `components` yet. The authenticators are in `components/auth/anonymous` and `components/auth/token`; they are the one part whose plugins import `server`, for `Principal`, the roles and `Authenticator`, since `server` consumes the interface. An authenticator constructor takes the block and the data directory, `func(config.Plugin, string) (server.Authenticator, error)`, as a signer constructor does, so the token plugin can find its files.

Pass the part's contract test, which sits in `components/<part>`. For a `Store` that is `storetest.Run`, in `components/store/storetest`, which drives any `Store` through what `registry` relies on. A store's test file calls it once for each way the store can be opened. For a `DNSProvider` it is `dnsprovidertest.Run`, in `components/dns/dnsprovidertest`, which drives the provider through what the interface's comment promises. To pass it, a provider adds a `Lookup` method that reads its records back. The memory and zonefile tests pass `dnsprovidertest.ExampleZones`, and memory's also runs it with one zone and one provider, as against a real account. A provider for a hosted DNS service can also run the contract against a real account, outside CI, by passing zones the developer owns and has set aside for testing, since the apex cases write at the zone's own name. Such a zone serves one run at a time. The namecom provider's `TestLive` is one, skipped unless its token variable is set; [its README](../components/dns/namecom/README.md) gives the command. A run that dies partway can leave records for you to remove by hand; the next run reports those at the apex but not those under its random agent names. A part gets its contract test before its second implementation.

## Export a Config struct

The struct is the plugin's half of the file: one field per setting, with a `yaml` tag giving the key the operator writes. The sqlite plugin's struct has one field:

```go
// Config is the sqlite block of the configuration file (ADR 0003). The
// composition root decodes the block into it and passes Path to Open.
type Config struct {
	// Path is the database file, or Memory. Empty means a file named by
	// the composition root under the data directory.
	Path string `yaml:"path"`
}
```

- A plugin with no settings still exports the struct, empty, so that a key under its block is refused like any other.
- Use lowercase keys with underscores: `path`, `hosted_zone_id`, `busy_timeout`.
- Make the zero value mean the default, and state the default in the field's comment. Add the block to [Configuration](configuration.md) in the same pull request.
- A setting that may hold a secret is a `config.Secret`, as the `postgres` store's `connection` is. The operator gives it as a plain value, a file or an environment variable, and the plugin reads it with `Reveal`; the type never prints the value. A client library with its own credential chain, such as the AWS SDK, gets no field for it. In [Configuration](configuration.md#secrets), mark the setting as a secret.
- Do not import a YAML library. The `config` package reads the struct's tags, and it is the one package that imports YAML; a plugin imports `config` only for `Secret`.

The package's constructor takes ordinary arguments, as `sqlite.Open(path)` does, and never the `Config` struct. The table entry in `main` turns one into the other, which keeps the package usable by a program that never reads a file. A plugin that warns the operator at start logs the warning from its `ApplyLogger` method, as the memory DNS provider and the anonymous authenticator do.

## Add the table entry

Each part has a table in `cmd/dnsid-server/plugins.go` from name to constructor. The constructor receives the block and the data directory. It decodes the block into the plugin's `Config`, applies the defaults that depend on the server's own settings, and opens the plugin:

```go
var stores = map[string]storeConstructor{
	"postgres": openPostgres,
	"sqlite":   openSQLite,
}

func openSQLite(_ context.Context, plugin config.Plugin, dataDir string) (store, error) {
	var c sqlite.Config
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return sqlite.Open(cmp.Or(c.Path, filepath.Join(dataDir, sqliteFile)))
}
```

The `Decode` method refuses a key the struct does not declare, so a misspelt setting fails the start with the key named. The error for an unknown name lists the table's keys, so the entry is all a new name needs.

A store constructor also takes the `serve` command's context, which bounds opening the store, such as `postgres` connecting to its database. It returns the part's interface plus `io.Closer`. The `serve` command closes the plugin on shutdown, and the compiler refuses an entry whose store cannot be closed, so a connection pool or file handle is never leaked by omission. The table requires `Close` and `registry.Store` does not, because the registry never owns the store's lifecycle and a transaction handle must not carry a `Close`. A plugin with nothing to release satisfies it with one line:

```go
func (s *Store) Close() error { return nil }
```

An authenticator constructor takes the block and the data directory and returns `server.Authenticator`, since no authenticator has anything to close yet. A file with no `auth` block selects no authenticator rather than a default one, and the server refuses every `/v2` request.

A DNS provider constructor takes the block, the configured zone and the data directory, and returns `registry.DNSProvider`. Its `Config` embeds `dns.Config` with the tag `yaml:",inline"`, so every `dns` block takes `zones` and `ttl`. The provider publishes every record with that TTL, whatever TTL the record carries; the registry sets none. Every provider must hold the configured zone; `serve` checks that once at start and fails naming the zone and the plugin. The data directory is for a default location, as the `zonefile` plugin's `zones` directory. A file with no `dns` block selects the memory plugin holding the zone alone.

A transparency log constructor takes a context, the `tlog` block, the data directory and the log's prefix. It returns `registry.TransparencyLog` plus `Origin`, which the start line names. The prefix is the external URL plus `registry.LogPath`, as every record's `lr` names it, so the shipped plugin never chooses the origin. The scope is a key in the plugin's own block, because a log run elsewhere reports its own. The data directory gives the `tessera` plugin its default directory and key files. `components/tlog/tessera` is the only package that imports tessera, so another tessera storage driver is a key under the `tessera` block. A log written by another library, such as `sumdb/tlog`, is a sibling package, for example `components/tlog/sumdb`, with its own `Config` and its own entry in the table. It shares the key files, the witness and the policy document in `components/tlog`. A plugin for a log run elsewhere is its own package that implements `registry.TransparencyLog` over that log's submission API and reports the shared log's prefix. `Append` returns only after checkpoint publication; a failed or cancelled call may still have appended the bytes. `Size` must be no greater than the index of any new leaf appended after it returns; an older, smaller size is safe. The registry caches observed sizes and journals a conservative bound with the exact bytes at acceptance, without contacting the log. Recovery uses `Find` from that unchanged bound to recover completed appends. Duplicate leaves are permitted by the method's logical-event replay rules. `Find(ctx, "", index, 1)` reads one known index without name or JSON filtering; a zero limit scans without a result cap. Implementations stop scanning when the limit is reached and return only checkpoint-covered bytes, waiting for publication until the context ends if needed. The registry retains its own journal for store and DNS recovery.

An event sink constructor takes only the `events` block and returns `registry.EventSink`, or nil for none, as the `none` plugin does. The `log` plugin gets the server's logger through the `ApplyLogger` hook. The registry calls `Emit` once for each transition, after the store transaction commits, on the request that made the transition. A sink therefore returns quickly and reports its own failures, since the transition has already happened. A sink that sends events elsewhere hands them to a queue of its own. The `log` plugin is `registry.LogEventSink`, beside the interface, with `registry.LogEventsConfig` as its block.

The name is the operator's contract with the plugin. Keep it lowercase, short and stable: `sqlite`, `postgres`, `route53`, `namecom`. Renaming one is a breaking change, which before 1.0 is a minor bump with no shim.

## Log through the server's logger

If the plugin logs, or holds state that might need to, implement `ApplyLogger(*slog.Logger)`, the `LoggerApplier` hook in `components/hooks.go`. That file holds the optional hooks a plugin of any part can implement; a plugin satisfies one without importing it. Before the server starts, `serve` builds one logger, collects the built parts and the registry in one list, and hands the logger to each part that implements the hook. Every part then writes to one log in one format. Keep the logger the plugin is given, and use `slog.Default()` until then, so the plugin also works in a program that never calls the hook. The sqlite and postgres stores, the journal and the tessera log keep the logger without writing to it yet. `serve` finds each hook by type assertion, so a new optional hook is one interface and one line in that loop.

```go
func (s *LogEventSink) ApplyLogger(logger *slog.Logger) { s.logger = logger }
```

## Provide metrics

If the plugin has something to count, implement `ProvideMetrics() []prometheus.Collector`, the `MetricsProvider` hook beside `LoggerApplier`. Before the server starts, `serve` builds one Prometheus registry, adds the Go and process collectors, and registers what each part that implements the hook returns, in the order of the parts list in `serve`; no element is nil. The server then counts its requests on the same registry and serves it at `/metrics`. A collector the registry refuses, such as one repeating a name already registered, fails the start naming the metric. Build the collectors once, in the constructor, never with `promauto` or on `prometheus.DefaultRegisterer`, so that two of the plugin in one program register without a panic. Keep every label's values bounded: never put an agent's name, a path, a token or an error message in one. The registry is the first implementer: its four `dnsid_` metrics are built in `registry.New`, incremented where the failures they count are logged, and returned by `Registry.ProvideMetrics`.

```go
func (r *Registry) ProvideMetrics() []prometheus.Collector {
	return []prometheus.Collector{r.metrics.attemptFailures, r.metrics.journalFailures, r.metrics.pending, r.metrics.oldestAge}
}
```

## Test and document the plugin

- The plugin's package passes the part's contract test for each way it can be opened.
- A `cmd/dnsid-server` test selects the plugin from a file and reaches health, as `TestServeWithSQLiteFile` does for sqlite, `TestServeWithAnonymousFile` for the anonymous authenticator and `TestServeWithTokenFile` for the token authenticator. A store that needs a server of its own, as postgres does, reaches health in its conformance profile instead, and its `cmd/dnsid-server` test checks that the file's settings reach the plugin.
- For a store, CI runs every conformance suite once per store profile. Add a file under `.github/conformance/` that selects the plugin, and a step in `.github/workflows/conformance.yml` that passes it as `DNSID_CONFORMANCE_CONFIG`. A DNS provider that publishes to a service gets a fake and the contract test instead; the `zonefile` plugin runs in CI under `compose.yaml`, with CoreDNS serving what it writes.
- Add the plugin to the part's row in [Surface](surface.md), its block to [Configuration](configuration.md), and its package to the map in [Package map](architecture.md).
- Run `make notices` after adding the dependency. CI fails when `THIRD_PARTY_NOTICES` is stale.

## Build a plugin outside this repository

A program that imports the module gets the same shape without a fork. It builds its own `main` with its own table and uses the same loader, so an operator configures its plugin with a name and a block in the same file:

```go
file, err := config.Load(path)
// ...
var c postgres.Config
if err := file.Store.Decode(&c); err != nil {
	return err
}
st, err := postgres.Open(ctx, c.Connection.Reveal())
// ...
handler := server.New(server.Deps{ /* st, once Deps carries the store */ })

mux := http.NewServeMux()
mux.Handle("/", handler)
mux.Handle("POST /cosign", theirAuth(cosign))
```

Mount the handler at the root without stripping a prefix, since every URL the server publishes derives from its configuration and agent hosts are routed by `Host`. The program's own routes get none of the server's authentication, body limit or metrics, so it gives them its own. They answer on every agent's host as well, since the program's router sees the request before the server does; a route that must not answer there uses a host in its pattern.

The program owns the table and the error for an unknown name. Listing the plugins shipped here beside its own carries them all, and this repository never learns the new plugin exists.
