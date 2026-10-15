# coredns

The `registry.DNSProvider` that publishes `_dnsid` TXT records by writing
an RFC 1035 zone file for the CoreDNS `file` plugin. The server writes the
file; CoreDNS serves it. Nothing else of ours talks to CoreDNS.

```go
p, err := coredns.Open(coredns.Config{
	ZoneFile:    "/data/coredns/agents.example.zone",
	Zone:        "agents.example",
	Nameservers: []string{"ns1.agents.example"}, // default ns1.<zone>
	TTL:         60 * time.Second,               // default
})
```

`Open` validates the configuration, reads the file if there is one and
writes it as the configuration says it should be. After `Open` the file
holds the configured SOA and NS and every `_dnsid` record it held before,
so a restart keeps what was published: the file is the state, there is no
other.

## The file

Every change, and `Open`, rewrites the whole file atomically: a temporary
file in the same directory, synced, renamed over the old one, mode 0644 so
a nameserver running as another user can read it. The SOA serial goes up
by one on each write, which is what the `file` plugin watches to reload
the zone. Records are written in name order, with absolute owner names,
so the same state is the same file.

```
; Managed by dnsid-server: rewritten whole on every change. ...
$ORIGIN agents.example.
$TTL 3600
agents.example. 3600 IN SOA ns1.agents.example. hostmaster.agents.example. 7 7200 3600 1209600 300
agents.example. 3600 IN NS ns1.agents.example.
_dnsid.alpha.agents.example. 60 IN TXT "v=dnsid1;gi=...;ek=..." "...rest of the record"
```

A record longer than 255 bytes is split into strings of 255, which a
resolver joins back; quotes and backslashes are escaped and anything
outside printable ASCII is written as `\DDD`. The SOA timers are fixed:
refresh 7200, retry 3600, expire 1209600, minimum 300, the last being the
negative-caching TTL a resolver applies to a name that has no record yet.

The file holds nothing but the SOA, the apex NS records and the `_dnsid`
TXT records. The SOA and NS come from the configuration, never from the
file, so changing `--coredns-nameserver` takes effect at the next start.
`Open` refuses a file with any other record, or a `$INCLUDE`, with an
error naming the line, because the next rewrite would drop it. An
operator who needs other records in the same parent puts them in another
zone file; CoreDNS serves as many as the Corefile names. The reader
accepts what a person would write, not only what the writer writes:
relative names, `@`, a blank owner, comments, parentheses, a missing TTL
or class.

An agent's name must be at or under the zone, or the record would never
be served from this file; a name outside it is refused with
`ErrOutsideZone`. Names are DNS names: case and a trailing dot do not
matter.

## Corefile

Mount the zone file's directory into the CoreDNS container, not the file:
every write replaces the file by rename, and a bind mount of the file
itself keeps pointing at the old inode. `reload` is how often the plugin
checks the serial; its default is a minute.

```
agents.example {
    file /zones/agents.example.zone {
        reload 2s
    }
    errors
    log
}
```

```bash
docker run -d --name coredns \
  -v /data/coredns:/zones:ro -v ./Corefile:/Corefile:ro \
  -p 53:53/udp -p 53:53/tcp coredns/coredns:1.13.1 -conf /Corefile
```

The data volume's `coredns/` directory is the default place for the file,
so the one `/data` volume can be shared read-only with the CoreDNS
container.

## Flags

`dnsid-server serve` selects and configures the provider with:

| Flag | Environment | Meaning |
|---|---|---|
| `--dns-provider coredns` | `DNSID_DNS_PROVIDER` | use this provider; `memory` is the default, `route53` and `namecom` the hosted ones |
| `--zone` | `DNSID_ZONE` | the managed zone the file holds; required by `serve` for every provider |
| `--coredns-zone-file` | `DNSID_COREDNS_ZONE_FILE` | path of the file; default `<data>/coredns/<zone>.zone` |
| `--coredns-nameserver` | `DNSID_COREDNS_NAMESERVER` | an NS record at the apex, repeatable; the first is the SOA primary; default `ns1.<zone>` |

`--dns-listen` is refused with this provider: the local nameserver serves
the memory provider's records, and here CoreDNS is the nameserver.

## Touchpoints

- Imports: `registry` (the `DNSProvider` it implements and the
  `ErrAlreadyExists` and `ErrNotFound` sentinels) and the standard
  library. No DNS library: a zone file is text.
- Imported by: `cmd/dnsid-server`. Its tests import `dnsprovidertest`.
- Interfaces: implements `registry.DNSProvider`; defines none.
- Flags and environment: none read here; `Config` carries everything and
  `cmd/dnsid-server` fills it from the flags above.
- Exported: `Config`, `Provider`, `Open`, `(*Provider).Record`,
  `ErrOutsideZone`, `DefaultTTL`.

## Tests

```bash
go test -race ./dnsprovider/coredns/
scripts/coredns-conformance.sh      # needs docker and dig
```

`TestContract` runs `dnsprovidertest` with a fresh zone file per case.
The rest read the written file back with the test's own reader, separate
from the package's parser, and check the SOA and NS, the TXT record and
its 255-byte split, the serial after every write and after a refused one,
that a reopened provider holds the records and continues the serial, that
the file is never left half-written and that a hand-written file reads.

`scripts/coredns-conformance.sh` is the done-when of step 11.2: it starts
the server with this provider, a `coredns/coredns` container serving the
written directory, checks over DNS that the container answers the zone's
SOA and NS from the file and is authoritative for it, then runs the
conformance runner against the server. The TXT lookup through the
container waits for a step that publishes a record (4.2, 4.4) and for the
runner's `--resolver` (4.6); the script says where to add it.
