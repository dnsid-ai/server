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

## Touchpoints

- Imports: standard library only.
- Imported by: `server`, `sqlite`, `dnsprovider/*`, `dnsserver`, `cmd/dnsid-server`.
- Tests also import `github.com/dnsid-ai/dnsid-go/log` to check that the
  state and reason vocabularies match the SDK's. The package itself does not.

## Tests

```bash
go test ./registry/
```
