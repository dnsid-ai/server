# Glossary

Terms as this repository uses them.

## Registry

The protocol role: the party that issues an agent's identity, publishes its signed `_dnsid` record and serves the status, key and log surfaces the specification requires. Any implementation can play the role. Code uses the name for the state machine package.

## DNSid Server

This implementation of the registry role: the Go module `github.com/dnsid-ai/server`, the `dnsid-server` binary and the container image. "Open DNSid Server" when the open-source nature matters. Never "dnsid-registry".

## Spec surface

The behaviour the IETF draft and the C2SP log extension require of a registry: the operational key (`ku`), entity key (`ek`) and status (`su`) services named by URL in the TXT record, and the tiled-log read surface. The draft defines their semantics and required properties, not their paths or schemas.

## Reference contract

The HTTP API this server defines beyond the spec surface, such as agent registration and lifecycle under `/v2`. A second implementation may adopt it for compatibility but the specification does not require it.

## Replaceable part

An interface the server consumes with a working default, so the server runs with nothing configured: `Store`, `DNSProvider`, `Authenticator`, the signer, the log storage, the event sink. Defined in the package that consumes it. Each is one block in the configuration file. _Avoid_: seam, extension point.

## Ask route

`GET /tls-ask?domain=<name>`, which the certificate manager in front of the server, Caddy in the reference setup, calls before it requests or renews a certificate for a name: yes for an ACTIVE agent's name and for the fixed hosts, the entity and the host of `external_url`, and no for anything else. _Avoid_: TLS hook, permission endpoint, TLS proxy for its caller.

## Plugin

One implementation of a replaceable part, selected by `name` in that part's block of the configuration file and configured by the block's `config` map, which only the plugin reads. A plugin is a package implementing the interface, an exported `Config` struct with YAML tags, and one entry in the table for that part in `main`.

## Secret

A plugin setting that may hold a secret, typed `config.Secret`: given in the configuration file as a plain value, a file or an environment variable, resolved at start, and never printed. _Avoid_: credential field, sensitive value.

## Token

A credential of the `token` authenticator: a random string the server generates into a file under the data directory, which a client sends as `Authorization: Bearer`. There are two, the admin token in `admin.token` and the user token in `api.token`; the server keeps only their SHA-256. _Avoid_: API key, bootstrap key.

## Admin

The role of the admin token's principal, for the operator: everything the user role may do, and the routes that need admin, such as reject. _Avoid_: root, owner.

## User

The role of the user token's principal, for the operator's clients and the conformance runner: the reference API except the routes that need admin. _Avoid_: member.

## Memory store

The `sqlite` store opened at `:memory:`: the local profile's store, the same code as the durable store under `/data` with nothing kept past exit. Not a test double.

## Pending-entry journal

Where the registry keeps each log entry it has taken and not finished: an ordered queue per agent, each entry chained to the one before it or to the agent's chain head, with its exact bytes, its sequence, its type and the log position its lookup starts from. Once the journal holds an entry it counts as submitted, and the server alone finishes it (ADR 0008): the resume pending process makes the store move the entry implies, writes the agent's records to DNS as the store says, then looks for the bytes in the log and finishes, or appends them when they are absent. An entry is removed only when the store holds both its move and its head and DNS matches the store. The file `journal.db` under the data directory, or memory in the no-file profile; it is not a replaceable part, and the `Store` knows nothing of it. _Avoid_: outbox.

## Resume pending process

The registry's periodic cleanup, which `Run` drives at start and every `resume_interval`: it walks each agent's queue in the pending-entry journal, whether or not an earlier attempt failed, making the store moves the queue calls for, writing the agent's records or withdrawing them as the store then says, and, whether or not a move or the DNS write failed, appending in order, and writes a warning line for each entry it could not finish. Runs never overlap. _Avoid_: resume pass, journal pass, periodic pass, sweep, reconciler.

## Chain head

The last entry of an agent's stream the registry finished, kept on the agent: its type, its sequence, its logical event ID, the hash of the state after it and its index in the log. The registry builds the next entry it signs, such as a REVOCATION, from it. The status route reports its type, sequence, index, logical event ID, entry hash and final event reference as where to look in the log, never as evidence that an entry is in the log, which comes from the log itself. Its ISSUANCE starts it, so an agent with a chain head has its ISSUANCE in the log. A REVOKED or RETIRED agent always has its closing entry queued or as its chain head: a revoke needs the ISSUANCE submitted, and a registration cancelled before that is deleted. An agent revoked after the submit is REVOKED with its ISSUANCE and REVOCATION queued, and has no chain head until they are in the log. _Avoid_: stream state, last entry.

## Agent

One registration of a name: the registry identifies it by its FQDN and its stream in the log. A name has at most one agent that is neither REVOKED nor RETIRED, and the store keeps every ended one; a lookup by name finds the current agent.

## Managed agent

An agent whose entity key this server holds, so the server signs the agent's record and log entries and can revoke or retire it on its own. The main path here.

## Self-managed agent

An agent whose owner is the only holder of its entity key, the key that makes the `ae` signature. The server cannot sign the agent's log entries, so it cannot revoke or retire the agent on its own, and a relying party needs to trust it much less. Optional, off by default.

## Managed zone

A DNS zone the registry publishes into and serves documents for. The DNS provider says which zones it holds; the operator configures one, which the provider must hold and which is the default for the entity and the external URL. A registration names its agent at or under a held zone.

## Entity key

The key of the accountable entity named by `gi`, which signs the `_dnsid` record. Here, one for the registry, answering for every managed zone. _Avoid_: owner key, org key.

## Operational key

The agent's own signing key, published as its JWKS and proven by countersigning the ISSUANCE entry. _Avoid_: agent key, public key (ambiguous).

## Publication

What a verifier reads for an agent: its signed `_dnsid` record, the `ku`, `ek` and `su` documents it names, and its entries in the log. dnsid-go checks fresh publication evidence before it activates a rotated key.

## Feature

One feature file of the conformance catalogue, named for the behaviour its scenarios check, such as `agent-register`, in the directory of its suite. A Background brings the agent to the state the scenarios start from.

## Scenario

One behaviour of a registry, written in Gherkin inside a feature, tagged with a name such as `@register`. Its steps run in order and the first that does not pass ends it.

## Suite

A named group of scenarios a registry implementation adopts as a unit, one directory of feature files: `spec` for what the draft requires, the others for compatibility with this server's reference contract.
