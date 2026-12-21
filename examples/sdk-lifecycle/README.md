# SDK lifecycle

Each SDK's `/v2` registry client takes an agent through its lifecycle against this server:

| SDK | Version | Pinned in | Program | Needs |
|---|---|---|---|---|
| [dnsid-go](https://github.com/dnsid-ai/dnsid-go) | v0.51.0 | the server's [`go.mod`](../../go.mod) | [`dnsid-go/main.go`](dnsid-go/main.go) | Go |
| [dnsid-py](https://github.com/dnsid-ai/dnsid-py) | 0.39.1 | [`dnsid-py/pyproject.toml`](dnsid-py/pyproject.toml) | [`dnsid-py/main.py`](dnsid-py/main.py) | [uv](https://docs.astral.sh/uv/) |
| [dnsid-ts](https://github.com/dnsid-ai/dnsid-ts) | 0.40.2 | [`dnsid-ts/package.json`](dnsid-ts/package.json) | [`dnsid-ts/main.ts`](dnsid-ts/main.ts) | Node.js and npm |

Each runs the released SDK from its registry (the Go module proxy, PyPI, npm), not a local checkout.

Each one does the same four steps:

1. Create the identity: register the agent's name and key, countersign its ISSUANCE entry and submit it. The agent becomes `ACTIVE` and its `_dnsid` record is published.
2. Verify it: resolve `_dnsid` and check the record, its keys, its status and the log.
3. Revoke it.
4. Verify again: this time verification fails.

## Run it

You need Docker and the SDK's toolchain. From this directory:

```bash
./run.sh       # dnsid-go
./run.sh py    # dnsid-py
./run.sh ts    # dnsid-ts
```

It prints `verified: ACTIVE`, then `refused:` with the verifier's error, which names either the revoked status or the agent's withdrawn key document, whichever the verifier fetched first.

The stack listens on `127.0.0.1` ports 8080, 15353 and 443, so stop the repository's own stack (`make down`) first. `run.sh` removes the stack and its volume when it exits.

## What the stack is

A verifier follows the HTTPS URLs in an agent's `_dnsid` record, but the server container does not terminate TLS. [`compose.yaml`](compose.yaml) runs three services:

- **dnsid-server**, built from this repository, with [`config.yaml`](config.yaml): zone `agents.test`, entity `registry.test`, and `external_url` `https://registry.test`. The URL must be a name the proxy serves, not an IP address.
- **Caddy**, with the reference [`Caddyfile`](../../deploy/caddy/Caddyfile) and `local_certs`: TLS for `registry.test`, and for each agent's name after the server's ask route says the agent is `ACTIVE`, from Caddy's own local certificate authority, in front of the server. It is the setup [Certificates for agent hosts](../../docs/configuration.md#certificates-for-agent-hosts) describes, with Caddy's CA in place of Let's Encrypt.
- **CoreDNS**, with [`Corefile`](Corefile): serves the zone files the server writes, and answers `registry.test` with `127.0.0.1`, where Caddy listens.

## Step by step

`run.sh` does this:

```bash
docker compose up -d --build
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt caddy-root.crt

cd dnsid-go    # or dnsid-py, dnsid-ts
DNSID_DNS_SERVER=127.0.0.1:15353 \
DNSID_CA_BUNDLE=../caddy-root.crt \
DNSID_PRIVATE_HOSTS=.test \
DNSID_LOG_POLICY_URL=https://registry.test/tlog/dnsid-policy \
go run .       # or uv run main.py, npm ci && npm start
cd ..

docker compose down -v
```

The environment variables configure the verifier:

- `DNSID_DNS_SERVER` points it at CoreDNS.
- `DNSID_CA_BUNDLE` makes it trust Caddy's certificate authority.
- `DNSID_PRIVATE_HOSTS` allows the `.test` names, which resolve to a private address.
- `DNSID_LOG_POLICY_URL` takes the log's policy from the registry itself. That suits local testing; a production verifier uses a trust profile it got independently (`DNSID_LOG_TRUST_PROFILE_FILE`).

The registry client talks to the server directly on `http://localhost:8080`. The server's `anonymous` authenticator needs no token; with the `token` plugin, pass your API token to the registry client.

The Python and TypeScript programs countersign with the registry's entity key, which they read from `ek_url`. That URL is on `registry.test`, which this machine does not resolve, so they read it from the server's port with the `Host` header set; a deployment fetches it directly.
