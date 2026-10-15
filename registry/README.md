# registry

The domain of the registry role: the agent, its lifecycle states, the
transitions between them, and the `Store` the server keeps agents in. No HTTP.
Imports nothing else of this module.

## State machine

`State` is one of the specification's six states, in lifecycle order:
PENDING, PROVISIONING, VERIFYING, ACTIVE, RETIRED, REVOKED. `States()` lists
them; `Valid` and `Terminal` ask about one.

The transition table is `CanTransition(from, to)`:

| From | To |
|---|---|
| PENDING | PROVISIONING, REVOKED |
| PROVISIONING | VERIFYING, REVOKED |
| VERIFYING | ACTIVE, REVOKED |
| ACTIVE | RETIRED, REVOKED |
| RETIRED, REVOKED | nothing |

`Agent.Transition(to, now)` applies a move from the table and sets
`LastTransitionAt` and `UpdatedAt`. `Agent.Revoke(reason, now)` is the only way
to reach REVOKED, because that state carries a `RevocationReason`. Both leave
the agent untouched when they refuse.

A refused move is a `*TransitionError` naming the agent and both states, and
it matches `ErrTransition` with `errors.Is`. A missing or unknown reason, or
`Transition(StateRevoked, ...)`, matches `ErrRevocationReason`.

`RevocationReason` holds the draft's REVOCATION codes: `keyCompromise`,
`policyViolation`, `superseded`, `cessationOfOperation`. These are what the
status service reports and the lifecycle log records, and what dnsid-go's
verifier accepts. The SDK's revoke request uses a different pair,
`owner_request` and `key_compromise`; mapping those onto these codes is the
HTTP layer's job.

## Agent

`Agent` carries what the state machine and registration need: `FQDN`, `State`,
`OperationalKey` (the registered public JWK as bytes, a placeholder until
slice 3), `RevocationReason`, and `CreatedAt`, `UpdatedAt`,
`LastTransitionAt`.

## Store

`Store` keeps agents. `Tx` is its data surface: `CreateAgent`, `Agent` (get
by FQDN), `UpdateAgent` and `ListAgents` (ordered by FQDN), with `ErrNotFound`
and `ErrAlreadyExists` as the sentinels. Every method hands out and takes in
copies, so nothing a caller holds aliases the store. `Store` embeds `Tx` and
adds `InTransaction(ctx, func(tx Tx) error)`.

`InTransaction` passes the callback a transaction-scoped view: the same four
methods, but writes through it are visible to its own reads at once and to
everyone else only once the callback returns nil. An error from the callback
discards the writes and is returned as is. The `Tx` is valid only inside the
callback, and the callback must not call the `Store` it came from, since a
single-writer store would block on itself. A SQLite store runs the callback
inside one database transaction; the memory store holds a mutex for the whole
callback and restores a snapshot when it fails.

`MemoryStore` is that memory store, the local profile's store rather than a
test double. Its zero value is ready to use. Agents live in a map by FQDN,
stored by value with the key bytes cloned on the way in and out.

The contract is in [storetest](../storetest/README.md); every store passes it.

## Touchpoints

- Imports: standard library only.
- Imported by: `server`, `sqlite`, `dnsprovider/*`, `dnsserver`, `cmd/dnsid-server`, `storetest`.
- Defines: `Store` and `Tx`, consumed here; `MemoryStore` implements them.
- Tests also import `github.com/dnsid-ai/dnsid-go/log` to check that the
  state and reason vocabularies match the SDK's. The package itself does not.

## Tests

```bash
go test ./registry/
```

`TestMemoryStore` runs the `storetest` contract against `MemoryStore`.
