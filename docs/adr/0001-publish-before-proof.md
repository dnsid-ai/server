---
status: accepted
---

# Publish the record before proof of key possession, and report the state honestly

A registry can either refuse to publish an agent until it has proven possession of its key, or publish on the operator's word and never ask. Here, registration publishes the record and reports PROVISIONING, and only a proof of possession signed by the operational key moves the agent to ACTIVE. The draft defines no registration API but describes exactly these states, and it requires the status service to report the current one, so an agent that has not proven possession is discoverable and visibly unverified rather than hidden or silently trusted. This keeps one verification path for managed and self-managed agents with no operator switch. Relying parties that need proof check for ACTIVE.

2026-10-22: the proof was a challenge, a nonce issued at registration that the agent signed and posted back. It was removed ([#80](https://github.com/dnsid-ai/server/issues/80)) because the agent-countersigned ISSUANCE entry that activation appends to the log proves the same thing, that the agent holds the operational key it registered, and a second proof was surface to keep in parity across the server, the SDKs, the CLI and the cookbook for nothing. The decision stands: the record is published before proof, the state is reported honestly, and the proof that moves the agent to ACTIVE is now the ISSUANCE entry.
