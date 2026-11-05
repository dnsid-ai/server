---
status: accepted
---

# Idempotent log submission replaces registry recovery scans

The registry already knows each agent's stream and keeps the exact signed bytes of unfinished entries. It does not need an FQDN search to discover its own writes. `TransparencyLog.Append` now requires exact-byte idempotency across timeouts and restarts and returns an index only after checkpoint publication. `ReadEntry` reads a known index for ISSUANCE replay checks. The registry interface no longer requires `Size` or `Find`.

The remote plugin posts exact bytes to the separate service's `/submissions` endpoint, computes the C2SP leaf-hash identifier locally, polls its status, and verifies witnessed inclusion of those bytes under an operator-supplied policy. It does not follow a response's status URL or HTTP redirects. Its public log prefix is distinct from its transport URL, so an internal HTTP service can back a public HTTPS log reference. The registry's HTTP server can proxy standard log reads without holding the remote service's signing keys.

The registry journal still owns store and DNS recovery from its acknowledgement, independently of remote admission. Recovery repeats the plugin call with the original bytes; neither a timeout nor a rejection permits rebuilding, retimestamping or re-signing the row. A permanent remote refusal leaves the row pending for operator action. One registry owns each stream; automatic reconciliation of competing writers is not implemented.

The local Tessera plugin satisfies the same contract. It indexes integrated entry hashes in memory, rebuilds that index from durable log bytes after restart, and retains a live append attempt after callers stop waiting. A failed attempt whose outcome may be uncertain is not enqueued again while the process is live; restarting rebuilds its outcome from the log. Memory use grows with the local log; a large log needs a persistent dedup index or the separate service.

At startup, the registry verifies a published checkpoint under the plugin's policy and requires it to cover the highest completed journal index. Failure stops startup. This retains the previous rollback guard without exposing unpublished tree size; it is not a complete consistency or backup-integrity proof.

Journal schema version 2 drops `from_size`, the recovery scan bound. The upgrade from version 1 is transactional and retains pending bytes, attempts, timestamps and the highest completed index. An older binary cannot open the upgraded journal.

The plugin uses `dnsid-go v0.46.1` for exported checkpoint verification, raising the minimum Go version to `1.26.10`. The SDK also accepts fractional JWK extension members under JCS, so the old malformed-registration example is now an acceptance scenario.
