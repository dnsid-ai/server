---
status: accepted
---

# Agent hosts get their certificates from Caddy's on-demand TLS

The specification wants each agent's operational key (`ku`) served over HTTPS on the agent's own name. The other HTTPS hosts are fixed names the operator's proxy already serves: the entity, and the host of `external_url`. Agent names appear as agents register, at any depth under any zone the DNS provider holds, including zones the server starts to hold while it runs. The container does not terminate TLS, so the proxy in front of it has to get a certificate for each new name with nothing done by hand (#282).

## Decision

The documented setup puts an unmodified Caddy in front of the server as its proxy.

- Caddy's on-demand TLS gets a certificate for an agent's name on the first TLS handshake that asks for it, and renews it.
- Before ordering one, Caddy asks a route on the server whether it may: the ask route, which takes the name and answers 2xx when it is an ACTIVE agent or one of the fixed hosts, the entity and the host of `external_url`. Caddy orders nothing for any other name. A PROVISIONING agent may never be completed, and a RETIRED or REVOKED agent's records are withdrawn from DNS, so the CA could not validate its name; until cached records expire, its host keeps any certificate it got while ACTIVE.
- Only Caddy can call the ask route. It calls the server on its internal address, and every public site in the Caddyfile refuses the route's path.
- The fixed hosts are ordinary Caddy sites, and the ask route allows them as well (added in #301). A client fetching an IP-literal `external_url` sends no server name, and with on-demand TLS on, Caddy asks before it falls back to the certificate it already holds for that address.

The server gains the ask route and nothing else. The ACME client, certificate storage and renewal all stay in Caddy. The rule that the container does not terminate TLS stands. #301 builds the route, the Caddyfile and an end-to-end test on Caddy with its own CA, in place of Pebble. #314 runs it with a real name and a real CA.

## Considered options

On 2026-12-17, option 1 was measured and options 2 to 4 were estimated. Each was judged on ACME rate limits, the time from activation to the first successful HTTPS fetch of `ku`, and the code it adds.

The measurements ran on a local stack: the server with the zonefile provider, CoreDNS, Caddy 2.11, and Pebble 2.10, a test CA, with no validation delay. Latencies are lower bounds. The one DNS-01 timing, which applies to options 2 and 3, came from an ACME client writing its challenge through the zonefile provider. Estimates are marked *(est.)*.

| | New certificates (Let's Encrypt limits) | First request after ACTIVE | Code added to the server |
|---|---|---|---|
| 1. Caddy on-demand, ask route | One per agent: about 50 new agents in a burst, then about 7 a day, per registered domain; renewals are exempt, and since an on-demand certificate renews at a handshake rather than in the background, whether that renewal uses ARI (RFC 9773) is for #314 to measure | median 5.2 s, max 6.3 s (N=10); validation took 0.27 s, the rest was the test CA's order retry interval of 5 s | about 20 lines (the route); no dependency |
| 2. Wildcard per zone, DNS-01 | One per zone | none after the zone's first certificate; that one is a DNS-01 order, median 4.0 s, max 5.7 s (N=10) | *(est.)* about 50 lines for a one-label limit on agent names, plus an operator step for every new zone; doing that step automatically needs a new DNS provider method and an ACME client in the server |
| 3. Registry obtains at activation, DNS-01 | One per agent; `golang.org/x/crypto/acme` has no ARI; renewals without it are still exempt from the per-domain and per-account limits, but not from the failure limits | moves into activation: a DNS-01 order, median 4.0 s locally (N=10), plus a real DNS host's propagation in production | *(est.)* an ACME client, an account key, certificate storage in every store with a migration, renewal, backoff, and a way to hand certificates to the proxy |
| 4. TLS in the server, on demand | As option 3, with autocert | *(est.)* as option 1, the same mechanism in the server | *(est.)* about 40 lines of wiring around autocert, plus `:443` and `:80` listeners and a certificate cache; it reverses the rule that the container does not terminate TLS |

Options 1, 3 and 4 order one certificate per agent, so Let's Encrypt's 50 new certificates per registered domain per week is their ceiling. An operator who expects more can ask Let's Encrypt to raise it, through a form its rate-limits page says takes weeks. Option 2 avoids the limit but needs a step for every new zone: done by hand, which #282 rules out, or done by the server, which needs a new DNS provider method and an ACME client. Option 3 removes the first-request wait, at the cost of most of an ACME client.

Option 1 asks the least of the server. Its costs are:

- the per-domain ceiling;
- a few seconds for the first verifier of each new agent;
- Caddy as the proxy. Neither nginx nor Traefik has an ask hook, so an operator on another proxy has to build the same check against the ask route.

## No pre-warm

A pre-warm was tried. When an agent became ACTIVE, the server opened one TLS handshake for the agent's name to the proxy, so that Caddy would get the certificate before any verifier came. It made the first request slower: a median of 64.6 s (N=6), against 5.2 s without it.

- The ACTIVE event fires before the CA can resolve the new name. Locally, CoreDNS loads a changed zone file within its `reload 2s` interval. A real DNS host takes its own propagation time.
- The CA's validation failed, and Caddy waited 60 s before trying again. Every handshake for that name waited too.
- On Let's Encrypt, each such failure also counts toward the limit of 5 failed validations per name per hour.

Without it, the first request comes from a client that has already resolved the name, so the CA almost always can too. #314's run with a real DNS host and CA will show whether that holds.
