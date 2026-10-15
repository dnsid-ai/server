# dnsprovider/route53

The `registry.DNSProvider` that publishes `_dnsid` TXT records into an
Amazon Route 53 hosted zone. It is the only package in this module that
imports the AWS SDK: the Route 53 service client and, for the constructor
below, the SDK's default configuration loader. Nothing else of ours needs
to.

```go
// From the default AWS configuration: environment, shared files, roles.
provider, err := route53.NewFromEnvironment(ctx, "Z0123456789EXAMPLE",
	route53.WithTTL(60*time.Second)) // zero means DefaultTTL, 60s

// Or with a client the caller built, configured however the deployment wants.
provider := &route53.Provider{
	Client:       awsroute53.NewFromConfig(cfg),
	HostedZoneID: "Z0123456789EXAMPLE",
}
```

`NewFromEnvironment` builds the client; it does not touch the network, and
credentials are resolved on the first request, so a missing credential
surfaces from `PublishRecord`, not from the constructor.

## What it sends

Each agent's record is one TXT resource record set at `_dnsid.<fqdn>.`
with one value. Every call looks the set up first with
`ListResourceRecordSets` from the owner name and the TXT type, one item,
which is how Route 53 answers "is there a set at this name": the set when
there is one, the next set in the zone when there is not.

| Call | Found | Not found |
|---|---|---|
| `PublishRecord` | `ErrAlreadyExists`, nothing sent | one `UPSERT` of the new set |
| `UpdateRecord` | one `UPSERT` of the new set | `ErrNotFound`, nothing sent |
| `RemoveRecord` | one `DELETE` of the set as it was found | `ErrNotFound`, nothing sent |

The `DELETE` repeats the set the lookup returned, TTL and values included,
because Route 53 refuses a delete that does not match exactly. The value
is the record in TXT form: quoted, split into strings of at most 255 bytes,
with the quote and the backslash escaped. A record set of another type at
the same name is not the agent's record and is left alone.

The lookup and the change are two requests, so two servers publishing the
same agent at once could both pass the lookup; the server is a single
writer, so that does not happen here. An error from either request is
returned wrapped, so `errors.As` still finds the SDK's typed errors.

## Touchpoints

- Imports: `registry`, `github.com/aws/aws-sdk-go-v2/aws`, `.../config`,
  `.../service/route53` and `.../service/route53/types`.
- Imported by: `cmd/dnsid-server`, which selects it with
  `--dns-provider route53` and calls `NewFromEnvironment` with
  `--route53-hosted-zone-id` (`DNSID_ROUTE53_HOSTED_ZONE_ID`), required
  at start, so that `main` imports no SDK.
- Defines: `API`, the two Route 53 client methods the provider calls, so a
  test fakes a hosted zone in a few lines. `*route53.Client` satisfies it.
  `Option` and `WithTTL` for the constructor.
- Implements: `registry.DNSProvider`.
- Flags and environment: none. `Provider` carries everything; the client's
  own configuration reads the usual AWS environment.

## Tests

```bash
go test -race ./dnsprovider/route53/
```

`TestProvider` runs the [dnsprovidertest](../../dnsprovidertest/README.md)
contract against a fake hosted zone that keeps Route 53's listing and
change semantics. `TestChangeBatch` asserts the exact change request each
call sends, or that a refused call sends none. `TestNewFromEnvironment`
builds a provider under a hermetic environment (dummy static credentials,
no shared files, metadata service disabled), so it needs no network.
`TestOnlyThisPackageImportsAWS` runs `go list` over the module and fails if
any other package, in code or tests, imports the SDK.
