# dnsprovider/namecom

The `registry.DNSProvider` that publishes `_dnsid` TXT records through the
Name.com API v4, over `net/http` with no SDK. The caller supplies the API
credentials and the domain registered at Name.com that the managed zone
is; the HTTP client and base URL have defaults and can be replaced, which is
how the tests run against an `httptest` fake.

```go
provider := &namecom.Provider{
	Username: "operator",      // the Name.com username
	Token:    "...",           // the API token, sent as basic auth
	Domain:   "example.test",  // the managed zone
	// Client:  nil means a client with a 30s timeout
	// BaseURL: "" means https://api.name.com/v4; the test API is https://api.dev.name.com/v4
	// TTL:     0 means 300s, the lowest Name.com accepts
}
```

## What it sends

Name.com keeps one record per value, each with an ID, under a host relative
to the domain. An agent `agent.example.test` under the domain
`example.test` has its record at host `_dnsid.agent`; the domain itself has
it at `_dnsid`. A name outside the domain is a configuration error, not
`ErrNotFound`.

Every call first lists the domain's records, `GET
/domains/{domain}/records` page by page, and picks the TXT records at the
agent's host, case-insensitively. Then:

| Call | Found | Not found |
|---|---|---|
| `PublishRecord` | `ErrAlreadyExists`, nothing sent | `POST .../records` |
| `UpdateRecord` | `PUT .../records/{id}` of the first; `DELETE` of any others | `ErrNotFound`, nothing sent |
| `RemoveRecord` | `DELETE .../records/{id}` of each | `ErrNotFound`, nothing sent |

Bodies are `{"host", "type": "TXT", "answer", "ttl"}`; the record is sent as
the answer unchanged, since Name.com splits long TXT values itself. Should
the zone hold more than one TXT record at the host, which this provider
never creates, an update leaves exactly one and a remove clears them all.

A response outside 2xx is an `*APIError` carrying the status and the
message and details from the body, reachable with `errors.As`. The lookup
and the write are separate requests, so two writers publishing the same
agent at once could both pass the lookup; the server is a single writer.

## Touchpoints

- Imports: `registry` and the standard library.
- Imported by: `cmd/dnsid-server`, which selects it with
  `--dns-provider namecom` and fills `Username` and `Token` from
  `--namecom-username` and `--namecom-token` (`DNSID_NAMECOM_USERNAME`,
  `DNSID_NAMECOM_TOKEN`) and `Domain` from `--zone`; both credentials are
  required at start.
- Implements: `registry.DNSProvider`.
- Defines: `Record`, the API's record shape, and `APIError`.
- Flags and environment: none. `Provider` carries everything.

## Tests

```bash
go test -race ./dnsprovider/namecom/
```

`TestProvider` runs the [dnsprovidertest](../../dnsprovidertest/README.md)
contract against an `httptest` fake of the four endpoints, which checks
basic authentication and the JSON headers, pages its listing two records
at a time and records every request. `TestRequests` asserts the exact
sequence of requests and bodies each call sends and what the fake holds
afterwards; `TestPaging` that the listing follows `nextPage`; `TestAPIError`
that a 401 and a 500 surface as `*APIError`.
