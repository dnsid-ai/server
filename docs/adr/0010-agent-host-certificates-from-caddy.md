---
status: accepted
---

# Agent hosts get their certificates from Caddy's on-demand TLS

The specification wants each agent's operational key (`ku`) served over HTTPS on the agent's own name. The other HTTPS hosts are fixed names an operator's front end already serves: the entity, and the host of `external_url`. Agent names are different. They appear as agents register, at any depth under any zone the DNS provider holds, including zones the server starts to hold while it runs. The container does not terminate TLS, so something in front of it has to get a certificate for each new name with nothing done by hand (#282).

## Decision

The reference deployment puts an unmodified Caddy in front of the server.
- Caddy's on-demand TLS gets a certificate for an agent's name on the first TLS handshake that asks for it, and renews it.
- Before ordering one, Caddy calls the server's ask route. The route answers 2xx only when the name is an ACTIVE agent, so Caddy orders nothing for a name that is not a live agent.
- The fixed hosts are ordinary Caddy sites.

The server gains the ask route and nothing else. The ACME client, certificate storage and renewal all stay in Caddy. The rule that the container does not terminate TLS stands. #301 builds the route, the reference Caddyfile and an end-to-end test on Caddy and Pebble. #314 runs it with a real name and a real CA.

## Considered options

Four options were measured on 2026-12-17 against three things: ACME rate limits, the time from activation to the first successful HTTPS fetch of `ku`, and the code each adds. The measurements ran on a local stack: the server with the zonefile provider, CoreDNS, Caddy 2.11 and Pebble 2.10, the Let's Encrypt test CA, with no validation delay. Latencies are lower bounds. Options 2–4 were worked out on paper beside one local DNS-01 timing.

| | New certificates (Let's Encrypt limits) | First request after ACTIVE | Code added to the server |
|---|---|---|---|
| 1. Caddy on-demand, ask route | One per agent: about 50 new agents in a burst, then about 7 a day, per registered domain; Caddy falls back to ZeroSSL past that; renewals use ARI (RFC 9773) and are exempt | median 5.2 s, max 6.3 s (N=10); validation 0.27 s, the rest the test CA's retry interval | about 20 lines (the route); no dependency |
| 2. Wildcard per zone, DNS-01 | One per zone | none after the zone's first certificate | about 50 lines for a one-label limit on agent names, plus an operator step for every new zone; doing that step automatically needs a new DNS provider method and an ACME client in the server |
| 3. Registry obtains at activation, DNS-01 | One per agent; `golang.org/x/crypto/acme` has no ARI, so renewals are not exempt | moves into activation: median 4.1 s locally (N=10), a real DNS host's propagation in production | an ACME client, account key, certificate storage in every store with a migration, renewal, backoff, and a hand-off to the front end: thousands of lines |
| 4. TLS in the server, on demand | As option 3 with autocert | as option 1 | about 40 lines of wiring around autocert, plus `:443` and `:80`, a certificate cache, and the end of the no-TLS rule |

Options 1 and 4 order a certificate per agent, so Let's Encrypt's 50 new certificates per registered domain per week is their ceiling. An operator who expects more asks Let's Encrypt to raise it, which takes weeks, or relies on the fallback CA. Option 2 avoids the limit but needs a manual step for every new zone, which #301 rules out. Option 3 removes the first-request wait at the cost of most of an ACME client.

Option 1 asks the least of the server. Its costs are the per-domain ceiling, a few seconds for the first verifier of each new agent, and Caddy as the front end: nginx, Traefik and cloud load balancers have no ask hook. An operator who keeps one of those either places Caddy behind it with TCP pass-through, or builds the same hook on the ask route.

## No pre-warm

A pre-warm was tried: on ACTIVE, the server opened one TLS handshake for the agent's name to the front end, so the certificate would exist before a verifier came. It made the first request slower: about 64 s against 5 s.
- The ACTIVE event fires before the CA can resolve the new name. Locally, CoreDNS loads the zone file up to 2 s later; a real DNS host takes its propagation time.
- The CA's validation failed, and Caddy waited 60 s before trying again. Every handshake for that name waited too.
- On Let's Encrypt, each such failure also counts toward 5 failed validations per name per hour.

A client that sends the first request has already resolved the name, so the CA almost always can too. #314 measures how often a real CA's view of DNS lags a client's.
