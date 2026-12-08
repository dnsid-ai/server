# SDK lifecycle

[`main.go`](main.go) uses [dnsid-go](https://github.com/dnsid-ai/dnsid-go)'s `/v2` registry client to take an agent through its lifecycle against this server:

1. Create the identity: register the agent's name and key, countersign its ISSUANCE entry and submit it. The agent becomes `ACTIVE` and its `_dnsid` record is published.
2. Verify it: resolve `_dnsid` and check the record, its keys, its status and the log.
3. Revoke it.
4. Verify again: this time verification fails.

## Run it

You need Docker and Go. From this directory:

```bash
./run.sh
```

It prints:

```
verified: ACTIVE
refused: dnsid: fetching ku JWKS for my-agent.agents.test: dnsid: HTTPS fetch returned HTTP 410
```

The stack listens on `127.0.0.1` ports 8080, 15353 and 443, so stop the repository's own stack (`make down`) first. `run.sh` removes the stack and its volume when it exits.

## What the stack is

A verifier follows the HTTPS URLs in an agent's `_dnsid` record, but the server container does not terminate TLS. [`compose.yaml`](compose.yaml) runs three services:

- **dnsid-server**, built from this repository, with [`config.yaml`](config.yaml): zone `agents.test`, entity `registry.test`, and `external_url` `https://registry.test`. The URL must be a name the proxy serves, not an IP address.
- **Caddy**, with [`Caddyfile`](Caddyfile): TLS for `registry.test` and `*.agents.test` from Caddy's own local certificate authority, in front of the server.
- **CoreDNS**, with [`Corefile`](Corefile): serves the zone files the server writes, and answers `registry.test` with `127.0.0.1`, where Caddy listens.

## Step by step

`run.sh` does this:

```bash
docker compose up -d --build
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt caddy-root.crt

DNSID_DNS_SERVER=127.0.0.1:15353 \
DNSID_CA_BUNDLE=caddy-root.crt \
DNSID_PRIVATE_HOSTS=.test \
DNSID_LOG_POLICY_URL=https://registry.test/tlog/dnsid-policy \
go run .

docker compose down -v
```

The environment variables configure the verifier:

- `DNSID_DNS_SERVER` points it at CoreDNS.
- `DNSID_CA_BUNDLE` makes it trust Caddy's certificate authority.
- `DNSID_PRIVATE_HOSTS` allows the `.test` names, which resolve to a private address.
- `DNSID_LOG_POLICY_URL` takes the log's policy from the registry itself. That suits local testing; a production verifier uses a trust profile it got independently (`DNSID_LOG_TRUST_PROFILE_FILE`).

The registry client talks to the server directly on `http://localhost:8080`. The server's `anonymous` authenticator needs no token; with the `token` plugin, pass your API token to `WithAuthToken`.
