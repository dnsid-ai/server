---
status: accepted
---

# Emit an event for every transition, and store none

Step 5.4 was to store an event for every transition and page them at `GET /api/v1/agent/{fqdn}/events`, in the shape dnsid-go's `GetAgentEvents` reads. It was built that way and then changed before it merged. The registry now emits an `Event` for every transition to an `EventSink`, a replaceable part with an `events` block in the configuration file. It keeps nothing beyond the agent's current state. `Store` has no event methods, and the reference contract has no events route.

The history the specification cares about is already kept. The transparency log holds an entry for each transition a relying party must know of: ISSUANCE on activation, REVOCATION and RETIREMENT. Those entries are signed, public and verifiable by anyone. The one transition a stored list adds is registration, and the agent's `created_at` already records it. A second, private list of the same facts would be one more thing to keep in step with the log. Every storage driver would also have to carry it, though nothing in the protocol reads it.

The event is for an operator who still wants to see what happened to an agent, or to feed it to their own logging. Each event names its type, using the reference contract's names: `CREATED` for the registration, then `READY` (`ACTIVE` since ADR 0009), `REVOKED` or `RETIRED`. It also names the agent, the spec states it left and entered, when it moved, and the revocation reason. `Event.LogEventType` named the log entry the transition calls for, and the line carried it as `log_entry`; both went with #235. A cancel deletes the agent and enters no state, so its event is `CANCELLED`, with an empty `To` (#249). The `log` plugin, the default, writes each event as a line in the server's log, and `none` drops them. A program that imports the module can supply its own sink through `registry.Options.Events`, and can serve what it keeps on a route of its own beside the handler `server.New` returns.

The registry emits the event after the store transaction commits, never inside it. A sink called inside the transaction can log a transition that then rolls back, for example when the DNS provider refuses the publish. Called after the commit, an event always describes a transition that happened. The cost is that an event is lost if the process stops between the commit and the call. That is acceptable for logging, and a sink that must see every transition can also read the log. This departs from design.md section 3.4, which runs a `TransitionObserver` inside the transaction so that an outbox row commits with the transition. The server has no outbox. If one is ever needed, it would be a store capability written in the transaction, not this sink.

## Not at parity

This leaves the server unlike its clients and other registries on one route:

- **dnsid-go.** `HTTPRegistryClient.GetAgentEvents`, with its `AgentEvent` and `EventListResponse` types, is part of the SDK's `RegistryClient` interface. Against this server it fails with 404 `not_found`, since the route is not in the contract. Nothing else in dnsid-go calls it, so verification, signing, tokens and publication are unaffected. The TypeScript and Python SDKs have no such call.
- **A hosted registry.** A hosted registry that serves the same reference contract answers the route with every transition of the agent, and its own end-to-end tests read that list. A client that reads an agent's history through the route works there and not here. The event types this server emitted were a subset of that contract's: `CREATED`, `READY`, `REVOKED` and `RETIRED` of its twelve. ADR 0009 renamed `READY` to `ACTIVE`, the specification's name.

Pre-1.0, a breaking change to the contract is a minor bump with no shim, so taking the route out of `api/openapi.yaml` needs nothing more. If clients come to need the route, it can come back, served by a sink that stores events or by reading the agent's entries from the log.

## Rejected

- **Store events in `Store`.** This was the first version of step 5.4. It puts a requirement on every storage driver that the protocol does not make.
- **Keep the route and answer 501.** A stub says the route is coming. This decision says it is not, and a client is better served by a 404 than by waiting for it.
- **Call the sink inside the transaction.** A log line for a transition that rolled back would be false. Only an outbox needs to be inside the transaction, and there is none.
