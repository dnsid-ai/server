---
status: proposed
---

# Journal-owned log recovery

The registry owns retries and keeps each entry's original signed bytes. A 202 acknowledges its durable journal write, not log admission or checkpoint publication. Acceptance does not contact the log. Before the first background append, recovery records a readable log size in the journal, then looks for the exact bytes from that bound. Later attempts reuse the bound and bytes. `Find` takes an inclusive start index and a result limit (zero for no limit); an empty name disables filtering, so `Find(ctx, "", index, 1)` reads one known index for ISSUANCE replay checks. It may wait for checkpoint publication until its context ends, and an empty result is reported as log unavailable for a stored ISSUANCE.

`TransparencyLog.Append` returns only after checkpoint publication, but does not promise unique leaf insertion. A timeout or failed lookup can leave an append unresolved, so a retry can add another leaf with identical bytes. Sections 8.1 and 13.2 of the c2sp-tlog method define these copies as one logical event: verification applies the first fully verified occurrence once. Copies still consume storage and scan limits. The local Tessera plugin does not keep a deduplication index or retain failed append jobs until restart.

The journal owns store and DNS recovery independently of log admission. A refusal never permits rebuilding, retimestamping or re-signing acknowledged work. A refused row remains pending with its failure recorded; the detailed agent status reports a generic error in its existing `error` object, without exposing backend diagnostics. Operators inspect the pending-entry warning for the cause. One registry owns each stream; automatic reconciliation between writers is not implemented.

Startup requires the plugin's readable size to cover the highest completed journal index. The local plugin reads integrated size. This is a rollback guard, not a complete consistency or backup-integrity proof.

Journal schema version 1 retains `from_size`. A new row uses -1 until recovery records its bound durably before append. Existing v1 bounds and pending bytes remain unchanged. Unsupported journal versions are refused without modification; preserve them and use a compatible binary. Do not downgrade while rows with unset bounds remain pending.
