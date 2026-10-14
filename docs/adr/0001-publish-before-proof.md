---
status: accepted
---

# Publish the record before proof of key possession, and report the state honestly

A registry can either refuse to publish an agent until it has proven possession of its key, or publish on the operator's word and never ask. Here, registration issues a challenge, publishes the record and reports PROVISIONING, and only a validated signature over the nonce moves the agent to ACTIVE. The draft defines no registration API but describes exactly these states, and it requires the status service to report the current one, so an unanswered agent is discoverable and visibly unverified rather than hidden or silently trusted. This keeps one verification path for managed and self-managed agents with no operator switch. Relying parties that need proof check for ACTIVE.
