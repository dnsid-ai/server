# dnsserver

The local nameserver: answers `_dnsid` TXT queries from the records the
memory `DNSProvider` holds, so a resolver pointed at it sees what the
registry would have published into a real zone. It is for the local profile
and the developer environment. A self-hosted server publishes through a real
provider and runs no nameserver.

```go
ns, err := dnsserver.Listen(ctx, dnsserver.Config{
	Addr:    "127.0.0.1:1053", // port 0 picks a free one; ns.Addr() reports it
	Records: provider,         // a *registry.MemoryDNSProvider
	Logger:  logger,
})
defer ns.Close()
```

`Listen` binds the address for UDP and TCP on the same port and starts
answering; the context is used only while binding. `Close` stops it, drains in-flight exchanges for up to five
seconds and returns the first serving error, if there was one.

## What it answers

The server holds no zone, only records. For a query name:

| Name | TXT | Other types |
|---|---|---|
| `_dnsid.<fqdn>` with a record | the record, authoritative, TTL 60s | NOERROR, empty |
| `<fqdn>` with a record (the name above the TXT) | NOERROR, empty | NOERROR, empty |
| anything else | NXDOMAIN | NXDOMAIN |

Names are matched case-insensitively, with or without the trailing dot. A
record longer than 255 bytes is split into 255-byte TXT strings, which
resolvers, dnsid-go's among them, join back. A UDP reply that does not fit
the client's buffer (512 bytes without EDNS0) is truncated so the client
retries over TCP. A query in a class other than IN is REFUSED.

Negative answers carry no SOA, because there is no zone to take it from. A
caching resolver in front of this server would therefore use its own
default negative TTL; nothing in the plan puts one there.

## Touchpoints

- Imports: `github.com/miekg/dns` and the standard library. Nothing of ours:
  the `Records` interface is defined here and `registry.MemoryDNSProvider`
  satisfies it without `registry` being imported.
- Imported by: `cmd/dnsid-server`, which starts it on `--dns-listen`
  (`DNSID_DNS_LISTEN`), off by default and only with `--store=memory`.
- Defines: `Records`, one method, `Record(fqdn) (string, bool)`, read on
  every query so a provider change shows in the next answer.
- Flags and environment: none. `Config` carries everything.

## Tests

```bash
go test -race ./dnsserver/
```

The tests start a server on `127.0.0.1:0` with a memory provider and query
it with the DNS library's client over UDP and TCP, and with Go's
`net.Resolver` dialled at the listener, which is how dnsid-go reads
records. They cover the long-record split and truncation, every negative
answer in the table above, and that publish, update and remove in the
provider show in the next query.
