---
status: accepted
---

# The server owns recovery from the journal write

A log entry passes through three places on its way to the log: the pending-entry journal, the store, and the transparency log. Until now a failure between the first two was handed back to the client: the registry deleted the journal row and answered an error, so the entry existed only if the client sent it again. The client is customer code. Making its retry the recovery path puts the server's consistency in code the operator does not run.

From the moment the journal holds an entry's exact bytes, the entry counts as submitted, and the server alone finishes it. The journal keeps an ordered queue of entries per agent, each chained to the one before it. Every write does the same steps: journal the entry at the tail, then run the resume pending process's walk of the queue at once. The walk first makes any move the store has not taken, building it from the entries' own bytes. It then looks for each entry in the log in order, appends it when absent, and advances the agent's head. An entry leaves the journal only when the store holds both its move and its head. A row the store contradicts stays, and is reported on every run. The rule covers ISSUANCE, KEY_ROTATION, REVOCATION and RETIREMENT alike, one at a time or queued together.

The documents still reflect the store, never the journal. A revoke or retire whose store move fails answers an error, because its answer describes the agent's state, and the state has not changed yet. A failed move does not hold back the log: the entry is still appended, so the log can lead the store until a later run makes the move, and the documents reflect the store meanwhile. The store can be rebuilt from the log, while an entry the log never received might not be signable again. The resume pending process makes the move later without the client. A submit answers 202 from the journal write, because its answer describes the submission, not the agent. Resubmitting stays idempotent but is never required.

A cancel stops a registration only until the countersigned ISSUANCE is journaled; after that the identity is committed, and a revoke appends the ISSUANCE and then a REVOCATION. A revoke never waits on the log: the store moves to REVOKED at once, and the REVOCATION is queued behind the ISSUANCE, so a revoke for a compromised key takes effect in the documents even while the log is failing. A remote log will not let the server prove an entry absent, so the rule does not depend on proving it.

The rejected alternative is to keep the client's retry as the recovery path and answer a 503 that tells it so. That is a smaller change, but every SDK and every integrator would then have to get the retry right for the log and the store to agree.

This amends ADR 0001's account of activation and replaces three rules from the pending-entry journal's first design: one unfinished entry per agent, a row whose store move failed is an orphan to delete, and a revoke that proves the ISSUANCE absent is a cancel.

2026-11-03: [#170](https://github.com/dnsid-ai/server/issues/170) extends the rule to DNS. No store transaction writes DNS any more. The resume pending process writes the records the store's state calls for, after the moves and before the log walk: an agent in a published state gets its records, any other agent gets none. Both provider calls succeed when DNS already matches, so they are repeated on every run until they take. A row also waits for DNS to match the store, so a provider failure keeps every row of the agent. The failure does not hold back the log, and a revoke or retire whose withdrawal fails still answers its new state. The journal row is the only marker that DNS is owed; nothing else is stored.
