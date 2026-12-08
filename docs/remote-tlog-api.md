# Remote tlog adapter contract

`components/tlog/remote` consumes this submission API and standard C2SP tiled reads. Paths are relative to the configured transport `url`; trust comes from the operator's local `policy` file. See [configuration](configuration.md#remote-tlog).

## Submissions

`POST /submissions` takes the exact canonical signed DNSid entry as `application/json`, 1–65535 bytes. The service checks authorization, signatures, stream identity, predecessor and lifecycle rules.

The submission ID is unpadded base64url of `SHA-256(0x00 || entryBytes)`. The service must persist acceptance and deduplicate exact retries across restarts, resolving existing submissions before fresh-admission checks, including timestamp checks.

POST accepts HTTP 200 or 202; `GET /submissions/<id>` accepts HTTP 200. Both return JSON:

```json
{
  "id": "<leaf-hash ID>",
  "outcome": "accepted",
  "status": "accepted",
  "status_url": "/submissions/<leaf-hash ID>"
}
```

| `status` | Meaning |
|---|---|
| `accepted` | Durable acceptance; publication pending |
| `included` | Index assigned; witnessed publication pending |
| `witnessed` | Required `index` and `proof` establish witnessed inclusion |

`index` is a canonical unsigned decimal string. `proof` is a JSON string containing the complete C2SP `tlog-proof`, including its signed checkpoint. Unknown fields are ignored; the adapter derives the lookup path and ignores `status_url`.

`Append` returns only after verifying the ID, outcome, exact entry inclusion, log signature, witness quorum and matching response/proof indexes. Requests time out after ten seconds; registry recovery bounds log work to five seconds per agent. Cancellation does not withdraw acceptance.

## Errors

Non-success responses may contain:

```json
{"outcome":"rejected","code":"stale_predecessor","message":"The stream predecessor is no longer authoritative."}
```

`outcome` may be `indeterminate`, or absent for lookup errors. A GET 404 does not prove an earlier POST cannot finish. Errors retain HTTP status, outcome, code and message in server logs. Recovery keeps the original journaled bytes; permanent refusals require operator action.

## Reads

The service must provide:

- `GET /checkpoint`, signed under the configured log and witness policy; 404 is allowed before publication.
- `GET /tile/{level}/{index}` and `GET /tile/entries/{index}`, including C2SP `.p/{width}` paths.

`Size` reports the verified published size, or zero before publication. `Find` verifies returned entries against one checkpoint using hash tiles; bundle lengths must match that checkpoint's width. It does not use the service's `/proof` endpoint or checkpoint archive.

Submission and checkpoint responses are limited to 1 MiB; entry bundles to 256 entries of at most 65535 bytes plus their two-byte lengths.
