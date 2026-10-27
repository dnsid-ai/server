---
status: accepted
---

# Keep an agent's transition history out of the store and off the API

Step 5.4 was to store an event for every transition and page them at `GET /api/v1/agent/{fqdn}/events`, in the shape dnsid-go's `GetAgentEvents` reads. It was built that way and then changed before it merged. The registry now tells an optional `TransitionObserver` of each transition, and keeps nothing beyond the agent's current state. `Store` has no event methods, and the reference contract has no events route.

The history the specification cares about is already kept. The transparency log holds an entry for each transition a relying party must know of: ISSUANCE on activation, REVOCATION and RETIREMENT. Those entries are signed, public and verifiable by anyone. The one transition a stored list adds is registration, and the agent's `created_at` already records it. A second, private list of the same facts would be one more thing to keep in step with the log. Every implementation of `Store` would also have to carry it, though nothing in the protocol reads it.

Some deployments still want a fuller history, for an audit trail or their own logging. The observer is the place for that. It runs inside the store transaction that commits the transition, after the agent is written and before its records are published, so what it writes through the transaction commits with the transition or not at all. An error from it rolls the transition back, so an observer that must never block a transition returns nil. The registry runs with none. A program that imports the module sets one with `registry.Options.Observer`, and can serve what it records on a route of its own through `server.WithHandler`. The observer is the hook that design.md section 3.4 sketches, with the transition passed as one `Event` value. `Event.LogEventType` names the log entry a transition calls for, for revoke and retire to use.

## Not at parity

This leaves the server unlike its clients and other registries on one route:

- **dnsid-go.** `HTTPRegistryClient.GetAgentEvents`, with its `AgentEvent` and `EventListResponse` types, is part of the SDK's `RegistryClient` interface. Against this server it fails with 404 `not_found`, since the route is not in the contract. Nothing else in dnsid-go calls it, so verification, signing, tokens and publication are unaffected. The TypeScript and Python SDKs have no such call.
- **A hosted registry.** A hosted registry that serves the same reference contract answers the route with every transition of the agent, and its own end-to-end tests read that list. A client that reads an agent's history through the route works there and not here.

Pre-1.0, a breaking change to the contract is a minor bump with no shim, so taking the route out of `api/openapi.yaml` needs nothing more. If clients come to need the route, it can come back: either served from an observer that stores events, or by reading the agent's entries from the log.

## Rejected

- **Store events in `Store`.** This was the first version of step 5.4. It puts a requirement on every storage driver that the protocol does not make.
- **Keep the route and answer 501.** A stub says the route is coming. This decision says it is not, and a client is better served by a 404 than by waiting for it.
