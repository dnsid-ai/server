# dnsid-devenv

A complete DNSid environment on one machine, for developing an agent or a relying party against: `dnsid-server` on the SQLite store with its local nameserver, a private CA, a TLS front that terminates HTTPS for the registry's base URL, the entity's name and every agent's name, and a resolver that answers for those names. The server never does TLS; the front does, in a second process of this command. Everything lives in one state directory, so the agents, the keys, the CA and the admin key survive `down` and `up`.

```
make build
bin/dnsid-devenv up
eval "$(bin/dnsid-devenv env)"
bin/dnsid-conformance --release          # every suite, on the exports alone
bin/dnsid-devenv down
bin/dnsid-devenv reset                   # down, then wipe the state
```

## Commands

| Command | Does |
|---|---|
| `up` | Creates the state directory, the CA (once) and a server certificate for the names (every time), the admin key (once), then starts `dnsid-server serve` and the front as two detached processes with pid files, and waits until the server answers through the front and the resolver answers for the zone. Refused while it is already up. |
| `down` | Stops the front, then the server, with SIGTERM and SIGKILL after ten seconds, and removes the pid files. The state stays. Nothing running is not an error. |
| `env` | Prints the exports below. It needs no running process, only a previous `up`. |
| `reset` | `down`, then removes the state directory. It refuses a directory that is not empty and holds no `config.json`, so a wrong `--state` takes nothing else with it. |

The global flag `--state DIR` (`DNSID_DEVENV_STATE`) names the state directory; the default is `$XDG_STATE_HOME/dnsid-devenv`, else `~/.dnsid-devenv`.

### `up` flags

A flag wins, then what the last `up` saved in `config.json`, then the default, so a second `up` after `down` keeps the ports and names the first one chose and `env` prints the same values.

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--zone` | `DNSID_DEVENV_ZONE` | `agents.localhost.test` | The managed zone agents are registered under. |
| `--entity` | `DNSID_DEVENV_ENTITY` | the zone | The accountable entity, the `gi` of every record and the host of the entity key document. |
| `--https-listen` | `DNSID_DEVENV_HTTPS_LISTEN` | `127.0.0.1:8443` | Where the TLS front listens. Its port is the base URL's and goes into the `ku` and `ek` URLs of every record (`dnsid-server --hosted-port`). Port 0 picks a free one, which is what the tests do. |
| `--resolver-listen` | `DNSID_DEVENV_RESOLVER_LISTEN` | `127.0.0.1:8453` | Where the resolver listens, UDP and TCP. Port 0 picks a free one. |
| `--server` | `DNSID_DEVENV_SERVER` | beside this binary, else on `PATH` | The `dnsid-server` binary to run. |

The server's own two listeners, plain HTTP and its nameserver, get fresh loopback ports on every `up`; nothing outside the state directory refers to them.

## What `env` prints

One `export NAME='value'` per line, for `eval`. The values are what dnsid-go's `config` package reads from the environment and what `dnsid-conformance` reads, so neither needs a flag.

| Variable | Value | Read by |
|---|---|---|
| `DNSID_REGISTRY_URL` | `https://localhost:<port>`, the base URL | dnsid-go's registry client |
| `DNSID_REGISTRY` | the same | the `dnsid` command |
| `DNSID_API_KEY` | the admin API key | dnsid-go's registry client, the `dnsid` command |
| `DNSID_DNS_SERVER` | the resolver, `host:port` | dnsid-go, for the record lookup and for resolving the names it fetches from |
| `DNSID_CA_BUNDLE` | `<state>/tls/ca.pem` | dnsid-go, trusted beside the system roots |
| `DNSID_PRIVATE_HOSTS` | `localhost,.<zone>[,<entity>]` | dnsid-go, which otherwise refuses a name that resolves to loopback |
| `DNSID_CONFORMANCE_BASE_URL`, `_API_KEY`, `_RESOLVER`, `_CA_FILE` | the same four values | `dnsid-conformance` |
| `DNSID_DEVENV_STATE`, `DNSID_DEVENV_ZONE` | the state directory and the zone | this command, and scripts |

`DNSID_LOG_POLICY_URL` is not printed yet. With log trust configured dnsid-go's verifier requires the agent's ISSUANCE entry in the log and a checkpoint with an accepted timestamp, and this server publishes neither until the transparency-log slice lands; the document is at `<base URL>/log/dnsid-policy` for when it does. Without log trust dnsid-go verifies the record, the keys and the status and then stops at the log step with a `log_error`.

The `dnsid` command reaches the registry with Go's default TLS roots, so for it run `SSL_CERT_FILE=$DNSID_CA_BUNDLE dnsid ...`, which makes that one process trust the CA.

## How it fits together

```
SDK / runner ──DNS──► resolver 127.0.0.1:8453 ──_dnsid.*.<zone>──► dnsid-server --dns-listen (loopback)
                      │ A for localhost, <zone>, *.<zone>, <entity>: 127.0.0.1
                      │ everything else: the system's nameservers
             ──HTTPS─► front 127.0.0.1:8443 ──HTTP, Host kept──► dnsid-server --listen (loopback)
                      │ certificate for localhost, <zone>, *.<zone>, <entity>, signed by the CA
```

The server runs with `--store sqlite --data <state>/data --base-url https://localhost:<port> --hosted-port <port> --dns-listen <loopback> --zone --entity`, and the admin key as `DNSID_BOOTSTRAP_ADMIN_KEY` in its environment, never on its command line. Every `DNSID_*` variable of the shell is stripped from both children's environment, so a value exported for an SDK never changes what the server does. The record's `ku` is therefore `https://<agent>.<zone>:<port>/.well-known/jwks.json`: the resolver sends the name to the front, the front presents the wildcard certificate, and forwards with the `Host` the server's host router needs. The memory DNS provider starts empty, so the server republishes every live agent's record from the store before it listens (`server.PublishAll`), which is what lets an agent verify again after `down` and `up` with no new event.

The server is a child process rather than `server.New` in this process so the environment exercises the real binary with the flags an operator uses, including `--store sqlite`, `--dns-listen` and `--hosted-port`, and so that it keeps running after `up` returns; the front is the same binary's hidden `front` command for the same reason.

## The state directory

```
<state>/
├── config.json      what up decided: names, addresses, the server binary
├── admin.key        the admin API key, mode 0600
├── data/            dnsid-server's --data: registry.db, keys/, tlog/
├── tls/ca.pem       the CA certificate (DNSID_CA_BUNDLE); ca.key beside it, mode 0600
├── tls/leaf.pem     the server certificate the front presents, reissued on every up; leaf.key beside it
├── server.pid, front.pid
└── server.log, front.log   appended on every up
```

Agent names are one label below the zone by default, which the wildcard certificate covers; a name with more labels, which the registry accepts, is not covered.

## Touchpoints

- **Imports**: `buildinfo`, `github.com/urfave/cli/v3` (flags), `github.com/miekg/dns` (the resolver) and the standard library: `crypto/x509` for the CA, `net/http/httputil` for the front. Nothing from `server`, `registry` or `client`: the command drives the server binary and knows only its flags.
- **Imported by**: nothing.
- **Runs**: `dnsid-server serve` with the flags above. `dnsid-server --hosted-port` and `server.PublishAll` exist for this command.
- **Flags and environment**: the tables above.

## Tests

```
go test -race ./cmd/dnsid-devenv/
```

`main_test.go` builds `dnsid-devenv`, `dnsid-server` and `dnsid-conformance` from the tree and runs the step's done-when: `up` on free ports, `env`, an agent registered and activated with dnsid-go's registry client configured from the exports alone, dnsid-go's `VerifyDomain` through the resolver and the CA (which passes the record, the keys and the status and stops at the log without log trust, and verifies with a stand-in log reader that vouches for the lifecycle binding until the server's log carries ISSUANCE entries), the spec and core suites through the runner on the exports alone, then `down`, `up`, the same agent verified again with the record and the event list unchanged, a refused second `up`, and `reset`. `-short` skips it. The other tests cover the resolver over UDP, TCP and Go's resolver, the CA and the names the certificate covers, the exports, the state directory and the precedence of `up`'s values.
