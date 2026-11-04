---
status: accepted
---

# Publish the record before proof of key possession, and report the state honestly

A registry can either refuse to publish an agent until it has proven possession of its key, or publish on the operator's word and never ask. Here, registration publishes the record and reports PROVISIONING, and only a proof of possession signed by the operational key moves the agent to ACTIVE. The draft defines no registration API but describes exactly these states, and it requires the status service to report the current one, so an agent that has not proven possession is discoverable and visibly unverified rather than hidden or silently trusted. This keeps one verification path for managed and self-managed agents with no operator switch. Relying parties that need proof check for ACTIVE.

2026-10-22: the proof was a challenge, a nonce issued at registration that the agent signed and posted back. [#80](https://github.com/dnsid-ai/server/issues/80) removed it. The ISSUANCE entry that activation appends to the log is countersigned by the agent, so it proves the same thing: the agent holds the operational key it registered. The challenge was a second proof of that fact, and one the server, the SDKs, the CLI and the cookbook all had to keep in step. The decision is unchanged. The proof that moves the agent to ACTIVE is the ISSUANCE entry.

2026-10-27: the proof landed with step 5.3. `POST .../tlog/issuance/prepare` answers the agent's ISSUANCE entry signed by the entity key, `POST .../tlog/events` takes it back countersigned by the operational key, appends it to the log and moves the agent to ACTIVE in the same transaction that republishes its records. Nothing else moves an agent there.

2026-11-03: the countersigned ISSUANCE counts as submitted once it is in the pending-entry journal, and the server finishes it from there; see ADR 0008.

2026-11-03: registration no longer publishes ([#170](https://github.com/dnsid-ai/server/issues/170)). The resume pending process (ADR 0008) publishes the records after the countersigned ISSUANCE is in the pending-entry journal: after the proof of possession is checked and before the log holds the entry. A PROVISIONING agent is no longer discoverable before its proof, so this record's title no longer describes the code. The status route still reports PROVISIONING until the entry is finished, and a relying party that needs the entry in the log still checks for ACTIVE.

2026-11-03: registration prepares the ISSUANCE entry, timestamped at the registration, and answers it with the agent ([#167](https://github.com/dnsid-ai/server/issues/167)); `GET .../tlog/issuance/prepare` reads it back and creates nothing.

2026-11-04: the registry no longer stores the prepared entry ([#178](https://github.com/dnsid-ai/server/issues/178)). The prepare route rebuilds it from the agent, timestamped at its `created_at`, and the submit checks the entry itself rather than comparing it with a stored copy: its domain, `gi`, `ek` and `ku` must be the agent's, the entity's, the entity key and the registered key, its `ts` no later than the registry's clock, and both signatures must verify. An entry with another timestamp signed again by the entity is accepted, so the proof of possession is still the countersignature over an entry this registry signed. What the agent's state record held now comes from the chain head, the journal and the log.
