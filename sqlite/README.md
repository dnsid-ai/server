# sqlite

The `registry.Store` on SQLite: one database file under the data directory,
one writer, the schema kept in embedded migrations. This is the store
`dnsid-server serve --store=sqlite` opens at `<data>/registry.db`; the
memory store in `registry` is the local profile's.

The package isolates the driver, [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite),
a pure-Go translation of SQLite, so the binary builds with `CGO_ENABLED=0`
and stays static. Nothing exported mentions a driver type.

## Touchpoints

- **Imports**: `registry` (the `Store`, `Tx` and `Agent` it implements and
  stores), `database/sql`, `modernc.org/sqlite`. Nothing else of ours.
- **Imported by**: `cmd/dnsid-server`. Its tests import `storetest`.
- **Interfaces**: implements `registry.Store`; defines none.
- **Flags and environment**: none. `Open` takes the file path from the
  caller.

## API

- `Open(path) (*Store, error)` opens or creates the database at `path`,
  creates the parent directory when missing, and applies any migrations the
  file has not seen. It refuses with `ErrSchemaTooNew` when the file was
  last migrated by a newer server.
- `(*Store).Close()` closes the connection. Required: SQLite checkpoints the
  WAL on the last close.
- `(*Store).SchemaVersion()` is the newest migration applied.
- The `registry.Store` methods. Outside `InTransaction` each statement is
  its own implicit transaction. `InTransaction` runs the callback inside one
  `BEGIN IMMEDIATE` transaction, so the write lock is taken when the
  transaction starts and concurrent transactions queue instead of failing
  with `SQLITE_BUSY` at their first write.

## How it is wired

The `*sql.DB` is limited to one connection. Every statement and transaction
of this process goes through it in turn, which is what "single writer"
means here: a transaction never contends with another connection of the
same process, and a read outside a transaction waits for any transaction in
flight. The connection is opened with:

| Setting | Value | Why |
|---|---|---|
| `_txlock` | `immediate` | `BeginTx` issues `BEGIN IMMEDIATE` |
| `busy_timeout` | 5 s | wait for a lock held by another process on the file, such as an operator's `sqlite3` shell |
| `journal_mode` | `WAL` | readers in other processes never block the writer |
| `synchronous` | `NORMAL` | durable across a crash of the process; the WAL makes `FULL` unnecessary |
| `foreign_keys` | `ON` | for later tables that reference `agents` |

The callback given to `InTransaction` must not call the `Store` it came
from. With one connection that call would wait for the connection the
transaction holds and never return. The `registry.Store` contract already
forbids it.

Copies: every agent returned is freshly scanned from a row, and every one
passed in is written to a row at once, so a caller never shares memory with
the store.

## Schema

`migrations/0001_agents.sql`:

```sql
CREATE TABLE agents (
    fqdn               TEXT PRIMARY KEY NOT NULL,
    state              TEXT NOT NULL,
    operational_key    BLOB NOT NULL,
    revocation_reason  TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    last_transition_at TEXT NOT NULL
);
```

Timestamps are RFC 3339 text in UTC with nanoseconds, so they round-trip at
full precision and read naturally in the file. A nil operational key is
stored as an empty blob, which reads back as an empty key.

`migrations/0002_challenges.sql`, at most one row per agent, deleted when
the challenge is answered:

```sql
CREATE TABLE challenges (
    fqdn       TEXT PRIMARY KEY NOT NULL,
    nonce      TEXT NOT NULL,
    issued_at  TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
```

`PutChallenge` is an upsert on `fqdn`; `DeleteChallenge` maps zero rows to
`ErrNotFound`, so consuming a challenge twice fails.

`migrations/0003_api_keys.sql`, one row per key, only the hash of the key:

```sql
CREATE TABLE api_keys (
    id         TEXT PRIMARY KEY NOT NULL,
    name       TEXT NOT NULL DEFAULT '',
    role       TEXT NOT NULL,
    hash       BLOB NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
```

`CreateAPIKey` is an `INSERT ... ON CONFLICT DO NOTHING` with no conflict
target, so a taken `id` and a taken `hash` are both `ErrAlreadyExists`;
`APIKeyByHash` uses the unique index; `ListAPIKeys` orders by `created_at`
then `id`, which is time order because the timestamps are RFC 3339 in UTC.

`migrations/0004_events.sql`, one row per transition, never updated or
deleted:

```sql
CREATE TABLE events (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    fqdn        TEXT NOT NULL,
    type        TEXT NOT NULL,
    from_state  TEXT NOT NULL,
    to_state    TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    actor       TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL
);
CREATE INDEX events_by_agent ON events (fqdn, seq);
```

`AppendEvent` reads `seq` back from the insert; `AUTOINCREMENT` keeps it
strictly increasing across every agent even after a rolled-back insert.
`Events` is `WHERE fqdn = ? AND seq < ? ORDER BY seq DESC LIMIT ?`, and
`ListAgents` pages with `WHERE fqdn > ? ORDER BY fqdn LIMIT ?`; a limit of
zero or less becomes SQLite's `-1`, no limit.

`migrations/0006_self_managed.sql` adds `self_managed INTEGER NOT NULL
DEFAULT 0` to `agents`: whether the agent hosts its own operational key.

`schema_version (version INTEGER PRIMARY KEY, applied_at TEXT)` is created
by `Open` itself, before any migration, and holds one row per applied
migration.

## Migrations

The schema is the embedded SQL files under `migrations/`, named
`<version>_<name>.sql` with a four-digit version: `0001_agents.sql`,
`0002_challenges.sql`, `0003_api_keys.sql`, `0004_events.sql`, and so on. `Open` reads them, sorts by version,
refuses duplicates, and applies each one whose version is above the
database's in its own transaction together with its `schema_version` row.
A failed migration rolls back and leaves the database at the previous
version, and `Open` returns the error.

To add one:

1. Add `migrations/<next version>_<name>.sql`. One file may hold several
   statements. Never edit a file that has shipped; add a new one.
2. Extend `agentColumns`, `scanAgent` and the statements in `sqlite.go` if
   the `agents` table changed, or add the new table's methods on `tx`.
3. Add the case to `storetest` first, if the `registry.Tx` contract grew,
   and run the tests. `TestReopen` checks `SchemaVersion`; bump its
   expectation.

There is no down migration. Pre-1.0, a change that cannot be expressed as a
forward migration is a new database.

## File layout under the data directory

`Open` takes the file path; `cmd/dnsid-server` passes `<data>/registry.db`
and closes the store after the HTTP server has shut down. While the store
is open SQLite keeps two more files beside it:

```
<data>/
├── registry.db        the database
├── registry.db-wal    write-ahead log, folded into the database on checkpoint
└── registry.db-shm    shared memory index for the WAL
```

The `-wal` and `-shm` files are part of the database until the last
connection closes. Copy all three, or stop the server, to take a backup.

## Tests

```bash
go test -race ./sqlite/
```

`TestStore` runs the `storetest` contract against a fresh temporary
database per case, including the eight-way concurrent transaction case.
`TestReopen` closes and reopens a file, `TestNewerSchemaRefused` checks
`ErrSchemaTooNew`, and `TestNilOperationalKey` the empty-key round trip.
