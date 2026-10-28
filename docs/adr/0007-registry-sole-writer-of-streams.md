---
status: proposed
---

# The registry is the only writer of its agents' streams

Every entry after an agent's ISSUANCE names its predecessor: its `seq`, the predecessor's event ID and the hash of the state after it. Section 11.1 of the c2sp-tlog log method requires the writer to reserve that predecessor before it prepares an entry, and to refuse the entry if the predecessor is no longer authoritative when it appends. A stream that holds two successors of one entry is a permanent contradiction: no later entry repairs it, and verification of the stream fails from then on.

This server meets that requirement by being the only writer of the streams it keeps. Only `Registry.resume` calls `TransparencyLog.Append`. The running set (`claim`) and the pending-entry journal, with one row per agent, keep at most one entry per agent in flight. The chain head on the agent records the last entry the registry finished, and the next entry chains from it. With one writer, that head is the authoritative predecessor, and the claim is the reservation. `TransparencyLog` stays small (`Append`, `Size`, `Find`, the checkpoint and the policy document) and knows nothing of streams or chains.

The cost falls on a log run elsewhere. The interface allows one, such as a log shared by many registries. If anything else can append to an agent's stream, for example an agent submitting its own KEY_ROTATION to a log that takes outside submissions, the head goes stale. The registry's next entry then becomes a second successor and breaks the stream. Plugging in such a log is therefore not a configuration change. It needs this decision revisited first.

## Considered options

- **Derive the predecessor from the log before each write**, as dnsid-go's `ChainForWrite` does through a source over the log. With other writers this shortens the window between reading the stream and appending to it, but does not close it, so it does not meet Section 11.1. With one writer it gives the same answer as the head, at the cost of a scan per write: `Find` has no index by name. It also takes away the store-only check `progress` makes on resume.
- **A larger `TransparencyLog` that is the Section 11.1 submission adapter**: `Submit(stream, entry, expectedPredecessor)`, idempotent on the entry's bytes and refusing a stale predecessor. This is the right shape for a log with other writers, and it would replace the journal's lookup of an entry by its bytes. It is not built now. With one writer it adds nothing the claim and the head do not already give. Every log plugin, tessera included, would have to implement reservations and idempotent submission. And the edge cases that keep the store and the log in step stay in the registry whatever the log does: the journal exists because the agent's state and its entry are two writes with no shared transaction.

## Consequences

- A `TransparencyLog` implementation that accepts appends from anyone but the registry is unsupported until the submission-adapter interface exists. When one is needed, the registry passes its chain head as the expected predecessor, and treats a refusal as a reason to re-read the stream and sign again.
- The chain head is never evidence of what the log holds. A wrong head can only produce an entry that verifiers reject. It never makes a verifier accept something false.
