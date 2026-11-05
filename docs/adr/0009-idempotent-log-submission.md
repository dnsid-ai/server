---
status: proposed
---

# Remote admission and journal-owned recovery

The registry owns retries and keeps each entry's original signed bytes. A 202 acknowledges its durable journal write, not remote admission or checkpoint publication. Acceptance does not contact the log. Before the first background append, recovery records a readable log size in the journal, then looks for the exact bytes from that bound. Later attempts reuse the bound and bytes. `ReadEntry` reads a known index for ISSUANCE replay checks.

`TransparencyLog.Append` returns only after checkpoint publication, but does not promise unique leaf insertion. A timeout or failed lookup can leave an append unresolved, so a retry can add another leaf with identical bytes. Sections 8.1 and 13.2 of the c2sp-tlog method define these copies as one logical event: verification applies the first fully verified occurrence once. Copies still consume storage and scan limits. The local Tessera plugin does not keep a deduplication index or retain failed append jobs until restart.

The remote plugin implements the [HTTP adapter contract](../remote-tlog-api.md). It posts exact bytes, computes their leaf-hash submission ID locally, polls progress, and verifies witnessed inclusion under an operator-supplied policy. The service's permanent exact-byte deduplication is a backend feature, not a requirement on every log plugin. The adapter follows neither redirects nor a response's status URL. Its public prefix may differ from its transport URL. Indexed reads and recovery scans build inclusion proofs from the tiles at one verified checkpoint snapshot; a service-specific proof archive can lag or miss publication and is not a read dependency.

The journal owns store and DNS recovery independently of remote admission. A refusal never permits rebuilding, retimestamping or re-signing acknowledged work. A refused row remains pending with its failure recorded; the detailed agent status reports a generic error in its existing `error` object, without exposing backend diagnostics. Operators inspect the pending-entry warning for the service's outcome and code. One registry owns each stream; automatic reconciliation between writers is not implemented.

Startup requires the plugin's readable size to cover the highest completed journal index. The local plugin reads integrated size; the remote plugin verifies a published checkpoint and uses its size. This is a rollback guard, not a complete consistency or backup-integrity proof.

Journal schema version 1 retains `from_size`. A new row uses -1 until recovery records its bound durably before append. Existing v1 bounds and pending bytes remain unchanged. Experimental v2 journals from earlier revisions of this branch are refused without modification; they must be preserved and opened with a compatible binary, not deleted to force startup.

The plugin uses `dnsid-go v0.46.1` for exported checkpoint verification and lifecycle-state hashing. The minimum Go version is `1.26.10`.
