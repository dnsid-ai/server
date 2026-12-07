---
status: accepted
---

# The /v2 contract uses the specification's words, not dnsid-go's

Under `/api/v1`, every wire shape this server shared with dnsid-go took dnsid-go's name, and dnsid-go's names came from the hosted registry. The answers repeated themselves in two vocabularies:

- An agent had a registry `status` in the SDK's words next to `protocolStatus.state` in the specification's. The SDK's words included READY for ACTIVE, VERIFICATION for PROVISIONING, and three values this server never produced.
- It was named twice, as `id` and as `domain`.
- Its revocation came from two places, `revocation_reason` and `protocolStatus.revocationReason`.
- Where its log entries stood was said three ways: `chain_head`, `chain_record_status`, and a `status_note` sentence.
- `dns_published` was computed from the state and said nothing the state did not.
- camelCase and snake_case were mixed.

Nothing calls `/v2` yet, and dnsid-go has to change to reach it anyway. So `/v2`, before an SDK adopts it, is the one point where these can go without a shim. PR #233 already removed the routes and fields nobody used, moved revoke to the specification's reason codes, and serves the contract at `GET /openapi.json`, whose `info.version` names the contract a server speaks. This ADR covers the response shapes that remain.

## Decision

From `/v2`, the reference contract uses the specification's words and says each thing once.

- **State.** An agent has one `state`, the specification's lifecycle state. A registration cancelled before its ISSUANCE was submitted is deleted, since the log holds nothing of it (#249 replaced the `cancelled` flag this ADR first named). The SDK's status enum goes. The fields under `protocolStatus` move to the top level as `state`, `last_transition_at` and `revocation_reason`, and `revoked_at` and `updated_at` go, since both repeat `last_transition_at`.
- **Name and registration.**
  - An agent is identified by `fqdn`, which registration requires; a caller that wants a random name generates the label. The same registration sent again before its ISSUANCE is submitted answers 200 with the first answer. `id` and `domain` go, `name` becomes `display_name`, and `domain_display` becomes `fqdn_display`.
  - A name can be registered again after its agent ends, so every agent shape carries `stream_id`, the registration's stream.
  - Revoke, cancel and retire take an optional `stream_id` query parameter. A request whose stream is no longer the name's current one is refused with 409, so a retry cannot end a newer registration of the same name.
- **The record.**
  - `publication_config` becomes `record`, keyed by the record's tags: `v`, `ku`, `ek`, `su`, `lr`, `gi` and `cu`. `publish_profile` becomes `v`, the record's publish profile, which every record carries. `max_key_age`, which is never set, goes. `managed` goes from the request and the answers until self-managed agents exist.
  - `record` holds every tag of the `_dnsid` record the registry publishes except the signature `sg`, with the value the published record carries, and is built from that record. A member goes only when the published record stops carrying its tag. A value that is the same for every agent is still the record's, so it stays.
  - A draft of this ADR dropped `publish_profile` as a constant before anyone checked it against the specification's tags, and the contract briefly had no `v`.
- **DNS.** `dns_published` is replaced by a DNS state the registry observes from its journal: `none` before anything was written (a PROVISIONING agent with no ISSUANCE submitted), `pending` until the registry has finished the agent's entries, DNS write included, then `published` or `withdrawn`. It can be `pending` with `pending_entries` empty.
- **Log entries.**
  - `chain_head` names the last entry the registry finished: `type`, `seq`, `event_id`, `entry_hash`, `index` and `event_ref` (the final event reference, `<lr>@<index>`, which is not an `lr`).
  - `pending_entries` replaces `chain_record_status` and `status_note`. It is an ordered list, oldest first, of the current registration's entries the registry has accepted but not yet made the head, each with `type`, `seq`, `event_id`, `entry_hash`, `queued_at` and `attempts`, so a client can stop waiting on its own deadline.
  - The list leaves out journal rows the head already covers, which the DNS state reports, and rows of an earlier registration of the name.
  - The journal is read before the agent, so a read racing a revoke or retire can miss its closing entry. It then answers `dns` `pending`, or the settled value when the entry also reached the head between the two reads while its DNS write failed, and a later read shows the entry in the list or at the head. An empty list with `dns` not `pending` means every entry is in the log.
  - A client matches its submission's `entry_hash` against the head or a pending entry. When a later entry has become the head, the client confirms its own entry by reading the stream in the log.
- **Answers.** Revoke, cancel and retire answer the agent in the same shape as the status route, a cancel the agent as it was before its delete. The submit's states are `queued` (202) and `logged` (200).
- **Routes.** The agent is read at `GET /v2/agent/{fqdn}/status` and entries are submitted at `POST /v2/agent/{fqdn}/events`, beside the `prepare/` routes. The status route keeps its name although it answers the whole agent and the specification's status service (`su`) is another document.
- **Origins.** The top-level `status_url`, built from the request's `Host` and `X-Forwarded-Proto`, goes. Every URL the contract answers then comes from configuration.
- **Refusals.** Every error answer is `{error, message}`, and one code may cover several cases that `message` tells apart. A request that finds another write holding the agent waits for it, with no deadline of the server's, and gets the route's own answer within the server's write timeout; past it the response cannot be written, and the client reads the status. Its handler answers 503 `submission_busy`, not 409, only when the request ends while it waits, so that answer usually reaches no one and carries no `Retry-After`. Competing writes for one agent are rare, a key rotation racing a retire for example, so the wait stays. The error code profiles go with the `legacy` one they existed for, since the dnsid-go version it served cannot reach `/v2`: this server's codes are the one spelling, the same on every route.
- **Strict requests, open answers.** The registration, revoke and rotation-prepare bodies refuse unknown fields with 400; the JWKs inside them and a submitted entry's signed bytes stay open. Answers may gain fields and enum values, and a client ignores what it does not know. A new agent lifecycle state is the exception: it is a breaking contract change, not an open enum value.

AGENTS.md's rule that a shape shared with dnsid-go takes dnsid-go's name is replaced: the reference contract takes the specification's names, and dnsid-go's `/v2` client follows the contract. Error codes are this server's own.

## Considered options

- **Keep dnsid-go's and the hosted registry's names on `/v2`, so one client shape serves both registries.** Rejected. It keeps every duplicate above, and with them the mapping tables a reader of the contract has to learn. It saves nothing either: dnsid-go needs a `/v2` client in any case and can map the hosted registry's names on its own side.
- **Address agents by `stream_id` in the path.** Rejected. Callers and the specification's documents know an agent by its name, and every call would first need a lookup. The optional precondition gives the same safety.
- **Let registration leave `fqdn` out and assign a random name** (#236). Dropped in #236: a client that lost the 201 could not tell which agent was its own, so a retry registered a second one and left the first PROVISIONING for good. Recognising that retry would have needed an idempotency key; a named registration is recognised by its name and its request.
- **Answer 200 for the bytes of any logged entry, not only the head.** Rejected for now. It needs a log read on a retry that only a client that went offline makes, and the log already answers it.

## Consequences

- Where routes are shared, the hosted registry and this server no longer answer the same shapes, nor spell their error codes the same way: this server's are its own.
- Every conformance table that names a response field changes, as do the conformance TUI and the SDK-compatibility tests. Those tests were skipped until dnsid-go had a `/v2` client (#245).
- The list route's redesign (#129) uses these names. It decided that a row is a registration (see `docs/surface.md`).
- Plans and documents written against `/api/v1` keep the old names as history.
