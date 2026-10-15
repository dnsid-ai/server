# tlog

The server's transparency log: one C2SP tiled log per server, stored by
[tessera](https://github.com/transparency-dev/tessera) on the local filesystem
and signed by an Ed25519 log key kept beside it.

The package isolates tessera. Nothing in its exported API mentions a tessera
type, so the HTTP read surface (step 7.2) and the registry (steps 7.3 and 7.4)
use the log without knowing how it is stored.

## Touchpoints

- **Imports**: tessera and its posix driver, `golang.org/x/mod/sumdb/note`
  for the signed-note key format. Nothing of ours.
- **Imported by** (planned): `server` for the read surface, `registry` for
  appending lifecycle entries, `cmd/dnsid-server` to open it.
- **Interfaces**: none exported. Internally the log key implements tessera's
  `note.Signer`.
- **Flags and environment**: none. Everything arrives in `Config` from the
  caller.

## Configuration inputs

`Open(ctx, Config{...})` takes:

| Field | Meaning |
|---|---|
| `Dir` | Directory for this log. The caller picks it under the data directory, for example `<data>/tlog`. |
| `Origin` | Checkpoint origin and log key name. Derive it from the operator's log prefix URL with `OriginFromLogPrefix`: `https://registry.test` gives `registry.test`, `https://log.example/log` gives `log.example/log`. That is the origin DNSid verifiers expect from the `lr` reference. |
| `Scope` | DNSid log scope for `lr` references: `public`, `testnet` or `private-<name>`. Validated, stored, returned by `Scope()`. |
| `CheckpointInterval` | How soon after integration a new checkpoint is published. Default one second, floor 100ms. Tests use 100ms. |
| `Logger` | `*slog.Logger` for lifecycle messages. Nil means `slog.Default()`. |

## Data directory layout

```
<Dir>/
├── log.key          Ed25519 log key, PKCS#8 PEM, mode 0600
└── log/             tessera posix storage, servable read-only as-is
    ├── checkpoint   latest signed checkpoint
    ├── tile/        hash tiles: tile/<L>/<N>[.p/<W>]
    │   └── entries/ entry bundles: tile/entries/<N>[.p/<W>]
    └── .state/      tessera's private coordination files (not sensitive)
```

The key is generated on first open and reused after a restart. The file holds
only the key, not the origin, so the operator can change the origin without
changing the key; the published checkpoint is re-signed under the new name at
the next publish.

## API

- `Open(ctx, cfg) (*Log, error)` creates or reopens the log. The context is
  used only while opening; background work stops on `Close`.
- `Append(ctx, data) (index, error)` adds one entry and returns once a
  published checkpoint covers it, so the index can be handed to a client that
  will verify inclusion straight away.
- `Checkpoint(ctx)` returns the latest signed checkpoint note.
- `Tile(ctx, level, index, width)` returns a hash tile; `width` is the
  partial width from a `.p/<W>` suffix, or 0 for a full tile.
- `EntriesTile(ctx, index, width)` returns an entry bundle.
- `Policy()` returns the C2SP tlog-policy document that trusts this log:
  its key and `quorum none`, since there are no witnesses yet.
- `VerifierKey()`, `Origin()`, `Scope()` expose the configured identity.
- `Close()` publishes a final checkpoint and stops background work.
- `ParseTileLevel` and `ParseTileIndex` parse the `{L}` and `{N}` path
  segments so the read surface can route `tile/{L}/{N...}` and
  `tile/entries/{N...}` without importing tessera.

Read methods return an error wrapping `ErrNotFound` when the resource does
not exist, which the read surface maps to 404.

## Entries

An entry is opaque bytes, at most 65535 bytes as the tlog-tiles spec
requires. The registry decides the content; for DNSid that is the signed
JCS-canonical lifecycle event envelope. Identical bytes appended twice get
two indexes: there is no antispam deduplication yet.

## Tests

```
go test -race ./tlog/
```

The tests open a log in a temp directory, append an entry, verify the
checkpoint against the log key with the signed-note format, check the tile
and entry bundle bytes against the spec, and reopen the directory to confirm
the key and the tree survive. tessera logs through klog to stderr during the
tests; that is expected.
