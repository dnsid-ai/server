# storetest

The contract every `registry.Store` honours, as one test suite. A store's own
tests call it with a function that opens a fresh, empty store:

```go
func TestMemoryStore(t *testing.T) {
	storetest.Run(t, func(*testing.T) registry.Store {
		return &registry.MemoryStore{}
	})
}
```

`open` is called once per subtest and may register cleanup with the `t` it is
given, so a SQLite store can open a temporary database per case.

## What it checks

- `CreateAgent`, `Agent`, `UpdateAgent` and `ListAgents` round-trip every
  field, with `ListAgents` ordered by FQDN and paged by `after` and `limit`
  without gaps or repeats.
- `PutChallenge`, `Challenge` and `DeleteChallenge` round-trip a challenge,
  replace on a second put, refuse an unknown agent and a second delete with
  `ErrNotFound`, copy in and out, and roll back with the transaction.
- `CreateAPIKey`, `APIKeyByHash`, `ListAPIKeys` and `DeleteAPIKey` round-trip
  a key, refuse a taken ID and a taken hash with `ErrAlreadyExists`, list
  by creation time then ID, refuse an unknown hash and a second delete with
  `ErrNotFound`, copy in and out, and roll back with the transaction.
- `AppendEvent` assigns a strictly increasing `Seq`, also after a rollback;
  `Events` is newest first, per agent, pages by `before` and `limit`, gives
  an empty list for an unknown agent, copies in and out, keeps nanosecond
  timestamps, and is visible inside and rolled back with the transaction.
- `ErrNotFound` and `ErrAlreadyExists` come back where the interface says, and
  `errors.Is` matches them inside a transaction too.
- Agents are copied in and out: changing one passed in or returned changes
  nothing stored.
- Timestamps keep nanosecond precision; they are compared with `time.Equal`,
  so a store may normalise the location.
- `InTransaction` commits when the callback returns nil, keeps nothing and
  returns the callback's error when it does not, lets the callback read its
  own writes, and serialises concurrent transactions.
- A cancelled context is refused by every method before it reads or writes,
  and `InTransaction` does not run its callback.

## Touchpoints

- Imports: `registry` and the standard library, nothing else.
- Imported by: the tests of `registry` (memory store) and `sqlite`.

## Tests

The package has no tests of its own; it is run through the stores.

```bash
go test ./registry/        # memory store
go test ./sqlite/          # SQLite store
```
