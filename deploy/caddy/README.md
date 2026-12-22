# Caddy in front of the server

Every agent's operational key is served over HTTPS on the agent's own name, and agents register at any depth under any zone the DNS provider holds, so the proxy in front of the server needs a certificate for each new name with nothing done by hand. The container does not terminate TLS. The documented setup puts an unmodified [Caddy](https://caddyserver.com/) in front of it, which gets each agent's certificate on demand ([ADR 0010](../../docs/adr/0010-agent-host-certificates-from-caddy.md)). The reference Caddyfile is [`Caddyfile`](Caddyfile), in this directory. Mount it at `/etc/caddy/Caddyfile` and set it through the environment:

| Variable | Default | Meaning |
|---|---|---|
| `DNSID_HOSTS` | required | The entity and the host of `external_url`, separated by a space, such as `example.com registry.example.com`. They are ordinary sites, with certificates from the start. |
| `DNSID_ACME_EMAIL` | required | The ACME account's email. Caddy falls back to ZeroSSL after Let's Encrypt only when an email is set, so the Caddyfile does not start without one. |
| `DNSID_SERVER` | `dnsid-server:8080` | The server's internal address, which Caddy proxies to and asks before it orders a certificate. |
| `DNSID_CADDY_OPTIONS` | empty | More [global options](https://caddyserver.com/docs/caddyfile/options), one per line, such as `default_sni`, described later on this page. |

Every other name that reaches Caddy is an agent's, and Caddy gets its certificate on the first TLS handshake that asks for it. Before it orders one, it calls the ask route, `GET /tls-ask?domain=<name>` on `DNSID_SERVER`. The route answers 200 for an ACTIVE agent's name, the entity and the host of `external_url`, and 404 `not_found` for any other name. Caddy orders nothing on a 404. It asks again before each renewal, so the certificate of an agent that is retired or revoked is not renewed and lapses within its lifetime. The first verifier of a new agent waits a few seconds while the certificate is issued.

- Only Caddy reaches the ask route: it calls it on the internal address, and every public site in the Caddyfile answers its path 404. Publish Caddy's ports, never the server's.
- Caddy needs ports 80 and 443 open to the internet, for the CA's HTTP-01 and TLS-ALPN-01 challenges.
- Caddy keeps its certificates and its ACME account under `/data`; mount a volume there. A Caddy that starts without it orders every certificate again.
- Caddy uses its default CAs, Let's Encrypt and then ZeroSSL. Another CA, or other challenge options, are Caddy's [issuer settings](https://caddyserver.com/docs/caddyfile/options#acme-ca); `local_certs` in `DNSID_CADDY_OPTIONS` gives every site a certificate from Caddy's own CA, as the compose stack does.
- Each agent has a certificate of its own, so Let's Encrypt's limit of 50 new certificates per registered domain per week bounds how fast new agents can be added (ADR 0010).
- When the host of `external_url` is an IP literal, as an agent at a zone apex needs, a client fetching `su` or `lr` sends no server name, and Caddy then looks the certificate up by its own local address. Behind NAT, or a container's published port, that is not the URL's address, so set `default_sni <address>` in `DNSID_CADDY_OPTIONS`.

Run only one server against a store; nothing enforces this yet (#276). To fail over, start a replacement on the same Postgres store (#270) after the old instance has stopped, and point `DNSID_SERVER` at it through the same internal name or load balancer as the API. Run one Caddy with a persistent volume, or several that [share storage](https://caddyserver.com/docs/caddyfile/options#storage), which then coordinate certificate management as a cluster.

The server's own settings, such as `entity` and `external_url`, are in [Configuration](../../docs/configuration.md).
