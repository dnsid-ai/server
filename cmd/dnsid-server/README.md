# dnsid-server

The Open DNSid Server binary and the default command of the container image. `dnsid-server serve` is the composition root: it reads flags, picks the store and the DNS provider, opens the transparency log and the issuer key under the data directory, and hands the concrete values to `server.New`. Nothing here holds domain logic; `main.go` and `serve.go` are the whole program.

## Touchpoints

- **Imports**: `server`, `registry`, `sqlite`, `tlog`, `dnsserver`, `dnsprovider/coredns`, `dnsprovider/route53`, `dnsprovider/namecom`, `buildinfo`, and `github.com/urfave/cli/v3` for the flags. It is the only package that knows every other package.
- **Imported by**: nothing.
- **Interfaces**: implements none; fills `server.Deps` with a `registry.Store`, a `registry.DNSProvider`, a `server.Authenticator` and a `tlog.Log`.
- **Flags and environment**: the table below. Every flag has an environment variable; a flag on the command line wins.

## Flags

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--listen` | `DNSID_LISTEN` | `:8080` | Address the HTTP server binds. The container does not terminate TLS and sits behind the operator's ingress. |
| `--store` | `DNSID_STORE` | `memory` | Store profile. `memory` keeps agents in the process and forgets them on restart. `sqlite` keeps them in `<data>/registry.db`, created with its schema on first start. |
| `--data` | `DNSID_DATA` | `/data` | Data directory, the one persistent volume: the SQLite database, the transparency log and the key material. |
| `--base-url` | `DNSID_BASE_URL` | `http://localhost:<port>` from `--listen` | Public origin of this server and its OIDC issuer, such as `https://registry.example`. Scheme and host only, no path. |
| `--token-lifetime` | `DNSID_TOKEN_LIFETIME` | `15m` | How long a token the OIDC issuer mints is valid, as a Go duration such as `5m` or `1h`. Keep it short; a relying party verifies the agent's status by itself. |
| `--log-prefix` | `DNSID_LOG_PREFIX` | `<base-url>/log` | URL the transparency log is published at. Its host and path are the checkpoint origin, and its path is where the read surface is mounted. |
| `--log-scope` | `DNSID_LOG_SCOPE` | `testnet` | DNSid log scope written into `lr` references: `public`, `testnet` or `private-<name>`. |
| `--zone` | `DNSID_ZONE` | none, required | The managed zone agents are registered under, such as `agents.example.com`. |
| `--entity` | `DNSID_ENTITY` | the zone | The accountable entity behind every agent, the `gi` tag of their records and the host their `ek` document is served on. |
| `--allow-self-managed` | `DNSID_ALLOW_SELF_MANAGED` | off | Accept a registration with `managed` absent or false: an agent on a name of its own, outside the zone, that hosts its own operational key over HTTPS for the registry to verify against when the challenge is answered. The registry serves and publishes nothing for such an agent. |
| `--agent-ca-file` | `DNSID_AGENT_CA_FILE` | none | PEM file of CA certificates trusted, besides the system roots, for the HTTPS hosts self-managed agents serve their operational key on; for agents under a private CA, such as the conformance runner's throwaway one. Read at start; a file with no certificate is refused. |
| `--self-managed-resolve` | `DNSID_SELF_MANAGED_RESOLVE` | none | `name=host:port`, repeatable: dial the address for a self-managed agent at or below the name instead of resolving it; the TLS handshake is still for the agent's name. Test-only, for a runner that hosts an agent on a loopback port under a name nothing resolves; the server warns at start when it is set. Never for a deployment. |
| `--allow-insecure-anonymous` | `DNSID_ALLOW_INSECURE_ANONYMOUS` | off | Treat every API request that carries no API key, or an unknown one, as an admin. Local profile only; the server warns at start when it is set. API keys still authenticate ahead of it. |
| `--bootstrap-admin-key` | `DNSID_BOOTSTRAP_ADMIN_KEY` | generated | An admin API key to install at start, at least 16 characters; treat it like a password. Idempotent: a restart with the same value adds nothing. Without it, a store with no keys gets a generated key printed once in the log, which with the memory store is every start. |
| `--hosted-port` | `DNSID_HOSTED_PORT` | none | Port written into the `ku` and `ek` URLs, the documents on the agents' and the entity's own names, when whatever terminates TLS for those names listens on a port other than the scheme's. `dnsid-devenv` sets it to its one HTTPS listener's port; a deployed server behind an ingress on 443 leaves it unset. |
| `--dns-listen` | `DNSID_DNS_LISTEN` | off | Address of the local nameserver that answers `_dnsid` queries from the memory DNS provider, UDP and TCP. Local profile: `serve` refuses it with any other `--dns-provider`. With `--store=sqlite` the agents survive a restart and the memory provider's records are rebuilt from them at start (`server.PublishAll`), so an agent from before the restart is answered for again without a new transition. |
| `--dns-provider` | `DNSID_DNS_PROVIDER` | `memory` | Where `_dnsid` records are published: `memory` (the local nameserver), `coredns` (a zone file), `route53` or `namecom`. |
| `--coredns-zone-file` | `DNSID_COREDNS_ZONE_FILE` | `<data>/coredns/<zone>.zone` | Zone file the `coredns` provider writes. |
| `--coredns-nameserver` | `DNSID_COREDNS_NAMESERVER` | `ns1.<zone>` | NS record of the zone in the written file, repeatable; the first is the SOA primary. |
| `--route53-hosted-zone-id` | `DNSID_ROUTE53_HOSTED_ZONE_ID` | none | Route 53 hosted zone of the managed zone, required by `--dns-provider=route53`. Credentials and region come from the AWS environment. |
| `--namecom-username` | `DNSID_NAMECOM_USERNAME` | none | Name.com API username, required by `--dns-provider=namecom`; the managed zone is the domain. |
| `--namecom-token` | `DNSID_NAMECOM_TOKEN` | none | Name.com API token, required by `--dns-provider=namecom`. |

`dnsid-server --version` prints the version and commit `buildinfo` was built with.

## The data directory

```
<data>/
├── coredns/<zone>.zone    the zone file (--dns-provider=coredns only, unless --coredns-zone-file moves it)
├── keys/entity.pem        Ed25519 entity key that signs every record, generated on first start
├── keys/oidc-issuer.pem   RSA issuer key, generated on first start
├── registry.db            the SQLite store (--store=sqlite only), with -wal and -shm beside it while running
└── tlog/                  the transparency log: log.key and tessera's tiles
```

Every file is created on first start and reused afterwards. Stop the server, or copy `registry.db` together with its `-wal` and `-shm` files, to take a backup. The memory store writes nothing under the directory, so a memory-profile restart starts empty.

## Running

```
dnsid-server serve --zone agents.example.test                              # prints a bootstrap admin key once
dnsid-server serve --zone agents.example.test --bootstrap-admin-key "$KEY"
dnsid-server serve --store sqlite --data ./data --zone agents.example.test --bootstrap-admin-key "$KEY"
docker run -p 8080:8080 -v dnsid-data:/data -e DNSID_STORE=sqlite -e DNSID_ZONE=agents.example.test -e DNSID_BOOTSTRAP_ADMIN_KEY="$KEY" dnsid-server serve
```

With `--allow-self-managed` an agent may also register on a name of its own, hosting its operational key there; the server verifies it against that host when the challenge is answered, over HTTPS with the system roots and `--agent-ca-file`. The conformance runner's `self-managed` suite hosts such an agent on a loopback port with a throwaway CA, so against it the server is started as:

```
dnsid-server serve --zone agents.example.test --bootstrap-admin-key "$KEY" --allow-self-managed \
    --agent-ca-file /tmp/ca/ca.pem --self-managed-resolve self-managed.example.test=127.0.0.1:20443
```

Every request under `/api/v1` needs `Authorization: Bearer <key>`; the bootstrap key is an admin and creates the others through `/api/v1/api-keys`. `scripts/conformance-image.sh IMAGE` is what CI runs: the image twice, once per store, with every suite under `--release` and a bootstrap key generated per run. `scripts/coredns-conformance.sh` runs the binary with the CoreDNS provider and a CoreDNS container serving the written zone.

## Tests

```
go test -race ./cmd/dnsid-server/
```

The registry publishes every agent's record into the provider when the agent is registered, republishes it on every later transition and withdraws it when the agent is retired or revoked; a publish that fails is logged and the transition stands (see the `registry` README). With the memory provider, which starts empty, `serve` publishes every live agent the store remembers before it listens, so a sqlite-profile restart answers for its agents again; a failure there is a warning in the log, not a refusal to start.

`serve_test.go` covers the wiring: the store each `--store` value opens and that an unknown one is refused, the authenticator the flags select over the store and that a bootstrap key authenticates through it, that a short `--bootstrap-admin-key` is refused at start, that the sqlite profile creates `registry.db`, closes it on shutdown and finds its agents on the next start, the base URL and log prefix derivations, the `--dns-listen` guards, the provider each `--dns-provider` value builds, and that a first start writes the issuer key, the entity key and the log, and a second start finds the same entity key. `keyfile_test.go` covers the key files.
