# registry

The domain of the registry role: the agent, its lifecycle states, the
transitions between them, the events that record them, the `_dnsid` record
it builds and signs, and the `Store` and `DNSProvider` the server keeps
agents and records in. No HTTP. Imports nothing else of this module;
dnsid-go for the record.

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

`Agent` carries what the state machine, registration, the record and the log
need: `FQDN`, `State`, `OperationalKey` (a `Key`: the current public JWK as
bytes and `Since`, when it became current), `KeyHistory` (every former `Key`,
oldest first, kept after a rotation and never served), `SelfManaged` (true
for an agent that hosts its own operational key on its own name, outside
the zone; false, the zero value, is the main path), `RevocationReason`,
`LogStream` (the opaque identifier of its lifecycle stream in the log, the
fragment of its record's `lr`, assigned at registration), `LogHead` (where
that stream ends, see "Log entries") and `CreatedAt`, `UpdatedAt`,
`LastTransitionAt`.

`PublishedKey(jwk)` is the key as the agent's JWKS serves it: every member
the agent registered, verbatim, with `kid` set to the key's RFC 7638
thumbprint (`Thumbprint(jwk)`) and `alg` to `AlgEdDSA` or `AlgES256` for its
type, the two members the draft-01 profile requires. dnsid-go gives its keys
exactly that `kid`, so an SDK agent's `domain#kid` names the key served; a
registered `kid` or `alg` that says otherwise is replaced. Both match
`ErrInvalidKey` for a key `Register` would refuse. `KeyAlgorithm(jwk)` is
the `alg` alone, and `VerifySignature(jwk, message, signature)` checks a
signature under the key the way `AnswerChallenge` checks the challenge
answer; the server's OIDC token endpoint uses both to verify an agent's
JWT-bearer assertion.

## Events

`Event{Seq, FQDN, Type, From, To, Reason, Actor, At}` is one entry in an
agent's history: the transition the registry made (`From`, `To`), what it
records it as (`Type`), the REVOCATION reason when there is one, who asked
(`Actor`, a principal's name, or the agent's own name when it answered its
challenge) and when. The registry appends one in the same transaction as
every transition, so the history and the state never disagree. `Seq` is
assigned by the store, strictly increasing across every agent, and is the
cursor a page is read from.

`EventType` holds the draft's five lifecycle event types under the names
its log carries, `ISSUANCE`, `KEY_ROTATION`, `REVOCATION`, `RETIREMENT`,
`MIGRATION` (a test checks them against dnsid-go's log package), plus
`REGISTRATION`, this registry's own audit event for the move into
PROVISIONING, which the draft has no event for and which is never written
to the transparency log. `EventTypes()` lists them; `Valid` asks about one.
`Register` records `REGISTRATION`, `AnswerChallenge` records `ISSUANCE` (as
PROVISIONING to ACTIVE, since VERIFYING is never persisted), `Revoke`,
`Cancel` and `Reject` record `REVOCATION` with the reason, and `Retire`
records `RETIREMENT`.

`Observer` is the seam for whatever must follow a transition outside the
store: `Observe(ctx, agent, event)` is called on the request's goroutine
once the event's transaction has committed, and owns its own failures. The
registry is its only consumer; `Registry.Observer` nil means no one is
told. Step 4.4's publisher is the intended implementation.

## Registry

`Registry{Store, Observer, Zone, ChallengeTTL, Now, Entity, EntityKey, Hosting}`
is the registry role over a `Store`. `Register(ctx, Registration{Name, Domain,
SelfManaged, OperationalKey, Actor})` creates an agent. A managed one is
below `Zone`: the name is `Domain` when given, which must be below the zone,
otherwise `Name.Zone`, otherwise `agent-<10 hex>.Zone`. A self-managed one
(`SelfManaged` true) is on `Domain`, required, which must not be the zone
or below it, since the registry hosts nothing for it; `Name` is ignored. The
key must be a public Ed25519 or P-256 JWK (`key.go` parses it with the
standard library and refuses a `d` member). The agent is stored PENDING, a
`Challenge` is put, the agent moves to PROVISIONING and the move is
recorded, all in one `InTransaction`; both are returned. Refusals: `ErrNoZone`, `ErrInvalidName`,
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
produces), deletes the challenge, moves the agent to ACTIVE and records the
`ISSUANCE` event. A refusal rolls the transaction back, so the agent stays
PROVISIONING and may answer again until the challenge expires. For a
self-managed agent the same checks run first, outside the transaction, and
then the `KeyFetcher` reads the JWKS the agent hosts on its own name; the
registered key must be in it, compared by thumbprint
(`ErrOperationalKeyUnreachable` when it could not be read over trusted
HTTPS, `ErrOperationalKeyMismatch` when another key is served). The fetch
is outside the transaction so a slow host never holds the store's lock,
and after the cheap checks so a wrong answer never makes the registry
reach out.

`Revoke(ctx, fqdn, reason, actor)` ends the agent from any non-terminal
state: REVOKED with the reason, the outstanding challenge consumed, a
`REVOCATION` event recorded, in one transaction. A RETIRED or REVOKED agent
is `ErrTransition` with the states in the `*TransitionError`; an unknown
reason is `ErrRevocationReason`. `Cancel(ctx, fqdn, actor)` ends a
registration that has not completed, a PENDING or PROVISIONING agent, as a
revocation with `cessationOfOperation`, since the specification has no
cancelled state; any other state is `ErrTransition`. Both are in
`lifecycle.go`.

`Retire(ctx, fqdn, actor)` ends an ACTIVE agent in good standing: RETIRED,
a `RETIREMENT` event recorded, the key left as it is. Retiring a RETIRED
agent is idempotent and records nothing; any other state is
`ErrTransition`. Nothing withdraws the record yet; that is the
`Observer`'s job once step 4.4 implements it.

`List(ctx, after, limit)` is one page of every agent ordered by name, the
store's `ListAgents` as it is.

`Events(ctx, fqdn, before, limit)` is one page of the agent's history,
newest first: at most `limit` events (0 means all) with `Seq` below
`before` (0 means from the newest). An unknown name is `ErrNotFound`. There is no reissue yet; an expired
challenge leaves the agent in PROVISIONING for good.

`Reject(ctx, fqdn)` turns away a registration whose challenge has not been
answered: in one `InTransaction` the agent moves from PROVISIONING to
REVOKED with `ReasonPolicyViolation` and its challenge is deleted. The
specification has no rejected state, so a rejected agent is a revoked one.
An agent in any other state is `ErrTransition`; an unknown or malformed name
is `ErrNotFound`.

## The record

`Hosting{Scheme, Port, BaseURL, LogPrefix, LogScope}` says where the documents a
record points at are served; every field has a default, and the defaults
put everything on the zone: `gi` and `ek` on the zone, `ku` on the agent's
name, `su` and the log on `https://<zone>`. `Entity` (default the zone) is
`gi` and the host of `ek`. The URLs are `OperationalKeyURL(fqdn)`
(`<scheme>://<fqdn>/.well-known/jwks.json`), `EntityKeyURL()`
(`<scheme>://<entity>/.well-known/dnsid-ek.json`), `StatusURL(fqdn)`
(`<base URL>/status/<fqdn>`) and `LogRef(agent)`
(`c2sp-tlog:<scope>:<log prefix>#<stream>`, validated by dnsid-go's
`c2sptlog.Reference`); the paths are the constants `OperationalKeyPath`,
`EntityKeyPath` and `StatusPathPrefix`, which `server` registers its
handlers under. `Scheme` defaults to the base URL's, or `https` when there
is none. `Port`, when set, goes into the `ku` and `ek` URLs after the name,
for a TLS front that serves those names on a port other than the scheme's,
as the developer environment's one listener does; empty means none.

`UnsignedRecord(agent)` is the draft-01 record as a `dnsid.TXTRecord` with
every required tag and no `sg`; `Record(agent)` signs it with `SignRecord`,
and `RecordTXT(agent)` marshals the signed record to the one TXT value a
`DNSProvider` publishes. `sg` is the entity key's Ed25519 signature over
dnsid-go's canonical content as unpadded base64url; `VerifyRecordSignature`
checks one (`ErrSignatureInvalid`). `EntityKey` is a `crypto.Signer` backed
by an Ed25519 key (`ErrEntityKey` otherwise); nil means one generated on
first use and lost with the process, which is fine for a test and wrong for
a server, so `cmd/dnsid-server` loads one from the data directory.
`EntityJWK()` is the one key of the `ek` document, `kid` its thumbprint and
`alg` `EdDSA`; `EntityKeyID()` is that `kid`.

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

`Store` keeps agents, their challenges, their events and the API keys. `Tx`
is its data surface: `CreateAgent`, `Agent` (get by FQDN), `UpdateAgent` and
`ListAgents(ctx, after, limit)` (ordered by FQDN, starting after the given
name, at most `limit` of them; `""` and `0` mean everything, and the last
FQDN returned is the cursor for the next page); `PutChallenge` (upsert by
FQDN; the agent need not exist), `Challenge` (get by FQDN) and
`DeleteChallenge`; `AppendEvent` (assigns `Seq`) and `Events(ctx, fqdn,
before, limit)` (newest first, `Seq` below `before`; an unknown agent gives
an empty list); `CreateAPIKey` (refused with `ErrAlreadyExists` when the ID
or the hash is taken), `APIKeyByHash`, `ListAPIKeys` (ordered by
`CreatedAt`, then ID) and `DeleteAPIKey`; with `ErrNotFound` and
`ErrAlreadyExists` as the sentinels. `DeleteChallenge` of a challenge that
is not there, and `DeleteAPIKey` of a key that is not there, are
`ErrNotFound`, so consuming a challenge or revoking a key twice fails.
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
local profile has a handful of keys. Events are one append-only slice in
`Seq` order, which a failed transaction truncates back.

The contract is in [storetest](../storetest/README.md); every store passes it.

## KeyFetcher

`KeyFetcher` reads a self-managed agent's operational key set from the
agent's own host: `FetchOperationalKey(ctx, fqdn)` returns the document at
`https://<fqdn>/.well-known/jwks.json` (`OperationalKeyPath`), or an error
matching `ErrOperationalKeyUnreachable`. The registry is its only consumer,
`Registry.KeyFetcher` nil means the default, and a verifier running as a
separate process would implement it the same way.

`HTTPSKeyFetcher{RootCAs, Resolve, Timeout}` is that default, in this
process: HTTPS only, TLS 1.2 or better, the host's certificate verified for
the agent's name against `RootCAs` (nil means the system roots; an
operator with agents under a private CA adds it), no redirects followed,
no proxy, at most 64 KiB read, `DefaultFetchTimeout` (10 s) per fetch.
`Resolve` maps a name, and every name below it, to the `host:port` the
fetch dials instead of resolving the name, with the TLS handshake still
for the agent's name; it exists for a test that hosts an agent on a
loopback port under a name nothing resolves, which is how the conformance
runner works, and a deployment leaves it empty.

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

## Publishing

`RecordPublisher{Registry, DNS, Logger, Attempts, Backoff}` is the `Observer`
that keeps DNS in step with the registry: on every event it publishes the
agent's signed record when `Agent.Published()` is true (PROVISIONING,
VERIFYING, ACTIVE) and withdraws it otherwise (RETIRED, REVOKED, by revoke,
cancel or reject alike). `Publish` tries `PublishRecord` and falls back to
`UpdateRecord` for a record that is already there; `Withdraw` ignores a record
that is already gone. A self-managed agent is skipped and `Published()` is
false for it whatever its state: its name is outside the managed zone, so
the agent publishes the record itself, in its own zone, after reading it
signed from the reference API's record and signature routes. It runs after the transaction has committed, so a DNS
API call never holds the store's lock. A failure is retried (`Attempts`,
default 3, `Backoff`, default 200 ms) and then logged at ERROR with the agent
and the event; the transition stands, since the store is the source of truth,
and the next transition republishes. `dns_published` in the status route is
`Agent.Published()`: what the registry intends, not what DNS was confirmed to
hold. `server.New` wires the publisher over `Deps.DNSProvider`.

`Registry.PublishAll(ctx, dns)` is the start-time resync for a provider that
forgets its records on restart: it walks `List` and publishes the signed
record of every agent whose `Published()` is true, replacing what the
provider holds, and withdraws nothing. No transition and no event result,
so an agent registered before a restart is answered for again as it was.
One agent's failure does not stop the others; the failures come back
joined. `server.PublishAll(ctx, deps)` wraps it for the composition root,
which calls it when the provider is the memory one.

## Log entries

An agent's lifecycle stream in the transparency log is a chain of
`dnsid.lifecycle` entries in the C2SP DNSid profile, which dnsid-go's
`c2sptlog` package encodes and verifies. The registry is the stream's only
writer, so it keeps the chain's head on the agent: `LogHead{Seq, Index,
EventID, EntryHash}` is how many entries the stream holds (the next entry's
`seq`), the latest entry's log index, logical event id and hex SHA-256; the
zero value is an empty stream. `LogHead.Holds(entry)` recognises a
resubmission of the latest entry's bytes.

The ISSUANCE is bilateral and the agent signs it, so it crosses the API:
`PrepareIssuance(agent)` builds the agent's ISSUANCE for its stream
(`lr`, `gi`, the entity key as `ek`, the agent's published key as `ku`,
`ts` now, `seq` 0) and signs it with the entity key; the agent countersigns
through dnsid-go and submits the exact bytes; `VerifyIssuance(ctx, agent,
entry)` parses them with dnsid-go against the stream, rebuilds the ISSUANCE
it would have prepared at the entry's timestamp and requires the signed
bytes to match, then has dnsid-go verify both signatures under the keys the
entry embeds, which the match proves are the entity's and the agent's. It
returns the `LogHead` the stream will have once the entry is appended, with
`Index` for the caller to fill in; `RecordLogEntry(ctx, fqdn, head)` then
moves the agent's head to it, refusing a head that does not follow the
stored one. Both require the agent ACTIVE (`ErrTransition`) and the stream
empty (`ErrLogPosition`): activation does not wait for the entry, the entry
follows activation, which is the order dnsid-go's client expects. An entry
that is not the one prepared matches `ErrLogEntry`; a signature that does
not verify `ErrSignatureInvalid`. `EntryHash(entry)` and
`LogEntryRef(agent, index)` (`<lr>@<index>`) are what a submission result
reports.

A REVOCATION or RETIREMENT is the accountable entity's to sign, so the
registry builds it itself: `LifecycleEntry(agent, event)` returns the entry
for the event's type, reason and time, chained to the agent's head (`seq`,
`prev_event_id`, and `prev_state_hash` over the ACTIVE state with the
agent's current key, computed as dnsid-go computes it) and signed by the
entity key, with the head the stream will then have. A stream with no
ISSUANCE matches `ErrLogPosition`: nothing could chain to the entry and no
verifier would see it, so the transition is logged nowhere but the status
document and the audit history.

A KEY_ROTATION is signed by the outgoing and the incoming key, so it
crosses the API like the ISSUANCE: `PrepareKeyRotation(agent,
previousKeyID, newKey)` builds the entry for the stream, chained to its
head, naming the current key by thumbprint and carrying the new key in its
published form; `previousKeyID` must be the current key's thumbprint
(`ErrKeyMismatch`), the new key a public Ed25519 or P-256 JWK that is
neither the current nor the entity key (`ErrInvalidKey`), the agent ACTIVE
with an ISSUANCE in its stream. `VerifyKeyRotation(agent, entry)` requires
the entry to sit at the stream's head, rebuilds the rotation it would have
prepared with the entry's timestamp and key and requires the signed bytes
to match, then verifies `prev_op` under the current key and `new_op` under
the new one; it returns the new key and the next head. `RotateKey(ctx,
fqdn, newKey, head, actor)` then, in one transaction, moves the current key
into `KeyHistory`, makes `newKey` current with `Since` now, moves the head
and records an `EventKeyRotation` through `move`, the one event that is not
a state change (the agent stays ACTIVE, `LastTransitionAt` does not move),
and tells the Observer so the record is republished.

Nothing here appends: `server` holds the log's write side, calls these
around its append, and serialises them so one agent's entries never race;
its log recorder is the `Observer` that calls `LifecycleEntry` after a
revocation or retirement commits.

## Touchpoints

- Imports: the standard library, `github.com/dnsid-ai/dnsid-go` (the
  `TXTRecord` and its canonical form) with its `log` and `log/c2sptlog`
  packages (the `lr` reference, stream IDs, the lifecycle entry envelope
  and its verification), and `github.com/lestrrat-go/jwx/v3/jwk` for the
  keys a log entry embeds.
- Imported by: `server`, `sqlite`, `dnsprovider/*`, `dnsserver`, `cmd/dnsid-server`, `storetest`.
- Defines: `Store` and `Tx`, consumed here; `MemoryStore` and `sqlite.Store` implement them. `Registry` is what `server` calls.
  `DNSProvider`, consumed here; `MemoryDNSProvider` implements it. `Observer`, consumed here; `RecordPublisher` implements it.
  `KeyFetcher`, consumed here; `HTTPSKeyFetcher` implements it.
- Tests also use dnsid-go's `log` package and its parser and JWKS wrapper to
  check that the state and reason vocabularies, the thumbprint and the
  algorithm names match the SDK's, and that a record this registry signs
  parses, validates and verifies with the SDK.

## Tests

```bash
go test ./registry/
```

`TestMemoryStore` runs the `storetest` contract against `MemoryStore`, and
`TestMemoryDNSProvider` runs `dnsprovidertest` against `MemoryDNSProvider`.
`logentry_test.go` prepares an ISSUANCE, countersigns it with dnsid-go's own
key provider and client, verifies and records it, and runs every refusal:
an agent not ACTIVE, a stream already issued, another agent's entry, a
missing or wrong countersignature, tampered content, garbage; and builds
the REVOCATION and RETIREMENT entries after it, checking their chain fields
and that dnsid-go accepts them for the stream; then rotates the key, with
the entry signed by both keys, and checks the history, the refusals (the
old key as previous, the current or the entity key as the new one, a stale
rotation, a stream without an issuance) and that a second rotation and a
retirement chain on.
