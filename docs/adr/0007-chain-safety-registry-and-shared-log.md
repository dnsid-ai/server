---
status: proposed
---

# Chain safety in the registry and in the shared log

Every entry after an agent's ISSUANCE names its predecessor: its `seq`, the predecessor's event ID, a SHA-256 of its signed bytes, and the hash of the state it left. Section 11.1 of the c2sp-tlog log method requires the writer to reserve that predecessor before it prepares an entry, and to refuse the entry if the predecessor is no longer authoritative when it appends. A stream that holds two successors of one entry is a permanent contradiction: no later entry repairs it, and verification of the stream fails from then on.

This server is strict and does its own book-keeping. Only `Registry.resume` calls `TransparencyLog.Append`. The running set (`claim`) and the pending-entry journal keep each agent's log writes serial. The journal holds one row per entry, each with its own `seq` and chained to the entry before it. The registry appends an agent's rows in order, so at most one entry per agent is on its way to the log at a time. The chain head on the agent records the last entry the registry finished. A new entry chains from the last entry in the journal, or from the chain head when the agent has none queued. Together they are the registry's reservation of the predecessor under Section 11.1, and the fast path needs no lookup in the log.

A shared log, written by several registries, is a planned step. With several writers only the log sees every stream, so the log must enforce the same rules at admission. It refuses a successor whose predecessor is no longer the stream's last entry, and it treats the same bytes submitted twice as one entry. When the shared log arrives, `TransparencyLog` grows the Section 11.1 submission-adapter shape: compare-and-append against an expected predecessor, idempotent on the entry's bytes. The registry passes its chain head as the expected predecessor. On a refusal it re-reads the stream, rebuilds its chain head and signs again.

## The chain rules belong in dnsid-go

The chain rules are the state hash, the check of a successor against its predecessor (`seq`, `prev_event_id`, `prev_state_hash`) and what makes two entries the same. The registry, the shared log and every verifier already depend on dnsid-go. Admission must apply exactly the rule verification applies, because a log that accepts what verifiers reject breaks the stream for good.

Today dnsid-go keeps these private (`lifecycleStateHash`, `validChainFields`), and `registry/chain.go` re-implements the state hash, tested against the spec's vectors. The ask of dnsid-go is to export the state hash and a check of a successor against its predecessor, so the registry and the shared log can call the rule verifiers use.

## Considered options

- **Derive the predecessor from the log before each write**, as dnsid-go's `ChainForWrite` does through a source over the log, as the only mechanism. With other writers this narrows the window between reading the stream and appending to it, but does not close it, so it does not meet Section 11.1. With one writer it gives the same answer as the chain head, at the cost of a scan per write: `Find` has no index by name. It also takes away the check `covers` makes on resume, which finds an entry already finished from the chain head alone.
- **A larger `TransparencyLog` that is the Section 11.1 submission adapter**: `Submit(stream, entry, expectedPredecessor)`, idempotent on the entry's bytes and refusing a stale predecessor. This is deferred until the shared log, which needs it. With one writer it adds nothing the claim and the chain head do not already give, and every log plugin, tessera included, would have to implement it. Keeping the store and the log in step stays in the registry whatever the log does: the journal exists because the agent's state and its entry are two writes with no shared transaction.

## Consequences

- Until the submission adapter lands, the registry assumes it writes its agents' streams alone. A `TransparencyLog` that accepts other writers before then can let the registry append a second successor.
- The chain head is never evidence of what the log holds. A wrong chain head can only produce an entry that verifiers reject. It never makes a verifier accept something false.
