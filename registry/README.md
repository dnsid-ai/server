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
`OperationalKey` (the registered public JWK as bytes), `RevocationReason`,
and `CreatedAt`, `UpdatedAt`, `LastTransitionAt`.

`PublishedKey(jwk)` is the key as the agent's JWKS serves it: every member
the agent registered, verbatim, with `kid` set to the key's RFC 7638
thumbprint (`Thumbprint(jwk)`) and `alg` to `AlgEdDSA` or `AlgES256` for its
type, the two members the draft-01 profile requires. dnsid-go gives its keys
exactly that `kid`, so an SDK agent's `domain#kid` names the key served; a
registered `kid` or `alg` that says otherwise is replaced. Both match
`ErrInvalidKey` for a key `Register` would refuse.

## Registry

`Registry{Store, Zone, ChallengeTTL, Now}` is the registry role over a
`Store`. `Register(ctx, Registration{Name, Domain, OperationalKey})` creates a
managed agent below `Zone`: the name is `Domain` when given, which must be
below the zone, otherwise `Name.Zone`, otherwise `agent-<10 hex>.Zone`. The
key must be a public Ed25519 or P-256 JWK (`key.go` parses it with the
standard library and refuses a `d` member). The agent is stored PENDING, a
`Challenge` is put, and the agent moves to PROVISIONING, all in one
`InTransaction`; both are returned. Refusals: `ErrNoZone`, `ErrInvalidName`,
`ErrInvalidKey`, `ErrAlreadyExists`. `Now` and `ChallengeTTL` (default
`DefaultChallengeTTL`, 15 minutes) have working zero values; nothing in the
package calls `time.Now` except through `Now`.

`Lookup(ctx, fqdn)` returns the agent and, while it is PROVISIONING, its
outstanding challenge (nil otherwise). An unknown or malformed name is
`ErrNotFound`.

`AnswerChallenge(ctx, fqdn, nonce, signature)` is the proof of possession:
in one `InTransaction` it moves the agent to VERIFYING (`ErrTransition`
when it is not PROVISIONING, which is what a replay sees), compares the
nonce with the outstanding one in constant time (`ErrChallengeMismatch`),
checks the expiry (`ErrChallengeExpired`), verifies the signature over the
nonce's bytes under the operational key (`ErrSignatureInvalid`; Ed25519, or
R||S over SHA-256 for P-256, which is what dnsid-go's key provider
produces), deletes the challenge and moves the agent to ACTIVE. A refusal
rolls the transaction back, so the agent stays PROVISIONING and may answer
again until the challenge expires. There is no reissue yet; an expired
challenge leaves the agent in PROVISIONING for good.

`Reject(ctx, fqdn)` turns away a registration whose challenge has not been
answered: in one `InTransaction` the agent moves from PROVISIONING to
REVOKED with `ReasonPolicyViolation` and its challenge is deleted. The
specification has no rejected state, so a rejected agent is a revoked one.
An agent in any other state is `ErrTransition`; an unknown or malformed name
is `ErrNotFound`.

`NormalizeFQDN` is the one name syntax the registry accepts: lower case, no
trailing dot, letters, digits and hyphens per label, DNS length limits.
`cmd/dnsid-server` runs `--zone` and `--entity` through it too.

## Challenge

`Challenge{FQDN, Nonce, IssuedAt, ExpiresAt}` is the nonce an agent signs
with its operational key to prove it holds it. `Nonce` is 32 random bytes as
unpadded base64url; the signature covers exactly those bytes. An agent has at
most one outstanding challenge. `Expired(now)` is true at and after
`ExpiresAt`.

## API key

`APIKey{ID, Name, Role, Hash, CreatedAt}` is a credential of the reference
contract as the store keeps it: the hash of the key, never the key, and the
role as a string the `server` package assigns and interprets. The registry
stores and finds them and does nothing else with them; the hashing and the
roles are documented in [server](../server/README.md).

## Store

`Store` keeps agents, their challenges and the API keys. `Tx` is its data
surface: `CreateAgent`, `Agent` (get by FQDN), `UpdateAgent` and `ListAgents`
(ordered by FQDN); `PutChallenge` (upsert by FQDN; the agent need not exist),
`Challenge` (get by FQDN) and `DeleteChallenge`; `CreateAPIKey` (refused with
`ErrAlreadyExists` when the ID or the hash is taken), `APIKeyByHash`,
`ListAPIKeys` (ordered by `CreatedAt`, then ID) and `DeleteAPIKey`; with
`ErrNotFound` and `ErrAlreadyExists` as the sentinels. `DeleteChallenge` of a
challenge that is not there, and `DeleteAPIKey` of a key that is not there,
are `ErrNotFound`, so consuming a challenge or revoking a key twice fails.
Every method hands out and takes in copies, so nothing a caller holds
aliases the store. `Store` embeds `Tx` and adds
`InTransaction(ctx, func(tx Tx) error)`.

`InTransaction` passes the callback a transaction-scoped view: the same
methods, but writes through it are visible to its own reads at once and to
everyone else only once the callback returns nil. An error from the callback
discards the writes and is returned as is. The `Tx` is valid only inside the
callback, and the callback must not call the `Store` it came from, since a
single-writer store would block on itself. A SQLite store runs the callback
inside one database transaction; the memory store holds a mutex for the whole
callback and restores a snapshot when it fails.

`MemoryStore` is that memory store, the local profile's store rather than a
test double. Its zero value is ready to use. Agents and challenges live in
maps by FQDN and API keys in a map by ID, stored by value with the byte
slices cloned on the way in and out; a lookup by hash is a scan, since the
local profile has a handful of keys.

The contract is in [storetest](../storetest/README.md); every store passes it.

## DNSProvider

`DNSProvider` publishes an agent's `_dnsid` TXT record into the managed
zone: `PublishRecord(ctx, fqdn, record)` creates it, `UpdateRecord` replaces
its content, `RemoveRecord` deletes it. `fqdn` is the agent's name; the
provider derives the owner name `_dnsid.<fqdn>` itself. The record content
is opaque here: step 4.2 builds and signs it, step 4.4 calls the provider on
each transition. Publishing an agent that already has a record is
`ErrAlreadyExists`; updating or removing one that has none is `ErrNotFound`.
Names are DNS names, so case and a trailing dot do not matter.

`MemoryDNSProvider` is the local profile's provider: records in a map, zero
value ready. `Record(fqdn)` reads one back, which is how the
[dnsserver](../dnsserver/README.md) answers queries. The contract is in
[dnsprovidertest](../dnsprovidertest/README.md); every provider passes it.

## Touchpoints

- Imports: standard library only.
- Imported by: `server`, `sqlite`, `dnsprovider/*`, `dnsserver`, `cmd/dnsid-server`, `storetest`.
- Defines: `Store` and `Tx`, consumed here; `MemoryStore` and `sqlite.Store` implement them. `Registry` is what `server` calls.
  `DNSProvider`, consumed here; `MemoryDNSProvider` implements it.
- Tests also import `github.com/dnsid-ai/dnsid-go` and its `log` package to
  check that the state and reason vocabularies, the thumbprint and the
  algorithm names match the SDK's. The package itself does not.

## Tests

```bash
go test ./registry/
```

`TestMemoryStore` runs the `storetest` contract against `MemoryStore`, and
`TestMemoryDNSProvider` runs `dnsprovidertest` against `MemoryDNSProvider`.
