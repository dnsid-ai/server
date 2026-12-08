---
status: proposed
---

# Chain safety in the registry and in the shared log

Every entry after an agent's ISSUANCE names its predecessor: its `seq`, the predecessor's event ID, a SHA-256 of its signed bytes, and the hash of the state it left. Section 11.1 of the c2sp-tlog log method requires the writer to reserve that predecessor before it prepares an entry, and to refuse the entry if the predecessor is no longer authoritative when it appends. A stream that holds two authenticated, distinct successors of one entry is a permanent contradiction: no later entry repairs it, and verification of the stream fails from then on.

This server is strict and does its own book-keeping. Only `Registry.resume` calls `TransparencyLog.Append`. The running set (`claim`) and the pending-entry journal keep each agent's log writes serial. The journal holds one row per entry, each with its own `seq` and chained to the entry before it. The registry appends an agent's rows in order, so at most one entry per agent is on its way to the log at a time. The chain head on the agent records the last entry the registry finished. A new entry chains from the last entry in the journal, or from the chain head when the agent has none queued. Together they are the registry's reservation of the predecessor under Section 11.1; preparing the chain needs no lookup in the log.

A shared log must independently enforce the same predecessor and admission rules. The remote service checks the predecessor carried in the signed entry and owns its durable submission identity. This does not require every `TransparencyLog` implementation to provide permanent leaf deduplication or a new compare-and-append interface.

## HTTP adapter update

The remote HTTP adapter uses its service's exact-byte submission identity and verifies inclusion evidence under the [HTTP adapter contract](../remote-tlog-api.md). Registry recovery retains a durable scan bound and looks for the original bytes before appending again. The method's Sections 8.1 and 13.2 treat copies of one signed payload as one logical event; duplicate leaves alone are not a chain fork. The predecessor is carried in the signed entry and checked by the service at admission. The registry still assumes it owns each stream: after a stale-predecessor refusal it retains the journal row for operator action instead of rebuilding and re-signing it. Automatic reconciliation between writers remains outside this adapter.

## The chain rules belong in dnsid-go

The chain rules are the state hash, the check of a successor against its predecessor (`seq`, `prev_event_id`, `prev_state_hash`) and what makes two entries the same. The registry, the shared log and every verifier already depend on dnsid-go. Admission must apply exactly the rule verification applies, because a log that accepts what verifiers reject breaks the stream for good.

dnsid-go v0.46.1 exports `LifecycleState.Hash` and `Client.CheckAppend`, sharing the state hash and append checks with verification. `registry/chain.go` uses the SDK's state hash, still checked against the method's vectors. The remote log applies the admission checks; the registry retains its journal and store sequencing.

## Considered options

- **Derive the predecessor from the log before each write**, as dnsid-go's `ChainForWrite` does through a source over the log, as the only mechanism. With other writers this narrows the window between reading the stream and appending to it, but does not close it, so it does not meet Section 11.1. With one writer it gives the same answer as the chain head, at the cost of a scan per write: `Find` has no index by name. It also takes away the check `covers` makes on resume, which finds an entry already finished from the chain head alone.
- **A larger `TransparencyLog` that is the Section 11.1 submission adapter**: `Submit(stream, entry, expectedPredecessor)`, idempotent on the entry's bytes and refusing a stale predecessor. The current HTTP service enforces this at admission without expanding the common plugin contract. With one writer it adds nothing the claim and the chain head do not already give, and every log plugin, tessera included, would have to implement it. Keeping the store and the log in step stays in the registry whatever the log does: the journal exists because the agent's state and its entry are two writes with no shared transaction.

## Consequences

- Each registry owns its agents' streams. The remote service refuses competing successors at admission; the local plugin assumes a single writer. An authenticated fork cannot be repaired by rebuilding already acknowledged work.
- The chain head is never evidence of what the log holds. A wrong chain head can only produce an entry that verifiers reject. It never makes a verifier accept something false.
