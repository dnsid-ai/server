# Remote tlog adapter contract

This document defines the service-specific HTTP API consumed by `components/tlog/remote`. C2SP standardizes the read resources and proof formats, not submission. An independent service can implement this contract without importing this server. The adapter's unit tests use an HTTP stub with signed Merkle evidence; the remote conformance profile also exercises a separately operated service and witness.

## Configuration and trust

The operator configures the public `prefix`, transport `url`, `scope` and a trusted local `policy` file. The policy supplies the log key and witness quorum; the service cannot select those keys. The prefix identifies the log in signed entries and proofs. The transport URL may be an internal HTTP URL. A public deployment must provide TLS at its public ingress. Redirects are refused. Every path below is relative to the transport base URL.

## Submission

`POST /submissions` takes one complete canonical signed DNSid entry as its exact request body, with `Content-Type: application/json`. Entry length is 1–65535 bytes. The service independently authorizes admission and checks signatures, stream identity, predecessor and lifecycle rules. A public read endpoint is not sufficient authorization to admit entries.

The submission ID is unpadded base64url of the C2SP leaf hash, `SHA-256(0x00 || entryBytes)`. It is not the DNSid logical event ID or the registry's hexadecimal `entry_hash`. Exact retries must resolve the existing submission before fresh-admission checks, including timestamp checks. Admission status and identity must survive service restart.

Successful responses are JSON:

```json
{
  "id": "<leaf-hash ID>",
  "outcome": "accepted",
  "status": "accepted",
  "status_url": "/submissions/<leaf-hash ID>"
}
```

`GET /submissions/<id>` returns the same shape. The adapter derives this path locally and ignores `status_url`. The status values are:

| Status | Meaning | Additional fields |
|---|---|---|
| `accepted` | The service durably owns the submission; publication is pending | None required |
| `included` | An index is assigned, but witnessed publication is pending | `index` and proof may be present; the adapter keeps waiting |
| `witnessed` | A checkpoint satisfying the configured witness policy covers the entry | Required `index` and `proof` |

A new durable acceptance can return HTTP 202. Successful lookup, retry and progress responses can return HTTP 200; POST 202 is also accepted by the adapter. Unknown fields are ignored. `index` is a canonical unsigned decimal string. `proof` is a JSON string containing the complete C2SP `tlog-proof` text, including its signed checkpoint.

`Append` succeeds only after the adapter verifies the response ID and outcome, exact entry inclusion, log signature, witness quorum, and equality of the response and proven indexes. Mere acceptance or an assigned index does not complete the registry journal row. Each HTTP request has a ten-second timeout, and registry recovery bounds the whole agent's log work to five seconds. Cancellation ends the caller's wait; it does not withdraw remote acceptance.

## Failures and recovery

An unsuccessful response can carry:

```json
{
  "outcome": "rejected",
  "code": "stale_predecessor",
  "message": "The stream predecessor is no longer authoritative."
}
```

`outcome` may be `indeterminate` when admission cannot be established. Lookup-only errors may omit it. Admission refusals use an appropriate non-success HTTP status, such as 403 for authorization, 409 for a busy stream or stale predecessor, 413 for size, 422 for invalid entries, 429 for capacity, or 503 for unavailable storage. A GET 404 means that resource is unavailable; it does not establish that an earlier POST cannot still finish.

The adapter retains HTTP status, outcome, code and message in its error. Network failures, malformed responses, redirects, excessive response bodies and invalid proofs are errors too. None authorizes the registry to discard or alter acknowledged bytes. Recovery retains the row and retries the same bytes. A permanent refusal needs operator action; it is not repaired by generating another timestamp, signature or successor.

`GET /api/v1/agent/<fqdn>/status` continues to report the pending `chain_record_status`. After a failed recovery of an entry beyond the stored head, its existing `error` object reports `tlog_unavailable` under the default error-code profile. The detail is generic; backend messages and addresses are not exposed. The error disappears once the head covers the entry. Pending-entry warnings retain the diagnostic service outcome and code. This is a pending workflow, not a protocol transition to FAILED or an admission guarantee.

## Read resources

The service provides:

- `GET /checkpoint`: a signed C2SP checkpoint with the configured witness quorum; 404 before publication is allowed.
- `GET /tile/{level}/{index}` and `GET /tile/entries/{index}`, including standard `.p/{width}` partial paths: C2SP hash tiles and length-prefixed entry bundles.

The adapter verifies checkpoints locally. `Size` is the verified published size, or zero before publication. `Find` scans from an inclusive index through a checkpoint snapshot, matches a nonempty `fqdn` without case, and verifies each returned occurrence's proof. A zero limit returns all matches; otherwise scanning stops at the requested result count. An empty name disables name and JSON filtering, so `Find(ctx, "", index, 1)` reads a known index from one bundle and verifies its proof; an uncovered index returns no entries. Bundle lengths must match the requested checkpoint width.

Filtered and indexed reads use Tessera's proof builder to construct an inclusion path from standard hash tiles at that operation's exact checkpoint snapshot, then verify it with the SDK under the configured policy. They do not require a service-specific `/proof` endpoint or an archived checkpoint: checkpoint publication can precede background archiving, and an archive poll can miss a published size. Submission responses still carry their own proofs.

A recovery lookup is not an absence proof for queued or unpublished appends. A retry can therefore produce duplicate leaves on a backend without permanent deduplication. The method's logical-event replay rules suppress their lifecycle effects. Log plugins are not required to return the same physical index on every exact-byte retry.

Submission and checkpoint responses are limited to 1 MiB. Entry bundles are limited to 256 entries of at most 65535 bytes plus their two-byte lengths. Standard log reads are also proxied under this registry's `/tlog`; the separately configured public prefix must serve those same resources.
