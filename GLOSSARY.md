# Glossary

Terms as this repository uses them.

## Registry

The protocol role: the party that issues an agent's identity, publishes its signed `_dnsid` record and serves the status, key and log surfaces the specification requires. Any implementation can play the role. Code uses the name for the state machine package.

## DNSid Server

This implementation of the registry role: the Go module `github.com/dnsid-ai/server`, the `dnsid-server` binary and the container image. "Open DNSid Server" when the open-source nature matters. Never "dnsid-registry".

## Spec surface

The behaviour the IETF draft and the C2SP log extension require of a registry: the operational key (`ku`), entity key (`ek`) and status (`su`) services named by URL in the TXT record, and the tiled-log read surface. The draft defines their semantics and required properties, not their paths or schemas.

## Reference contract

The HTTP API this server defines beyond the spec surface, such as agent registration and lifecycle under `/api/v1`. A second implementation may adopt it for compatibility but the specification does not require it.

## Replaceable part

An interface the server consumes with a working default, so the server runs with nothing configured: `Store`, `DNSProvider`, `Authenticator`, the signer, the log storage. Defined in the package that consumes it. Each is one block in the configuration file. _Avoid_: seam, extension point.

## Plugin

One implementation of a replaceable part, selected by `name` in that part's block of the configuration file and configured by the block's `config` map, which only the plugin reads. A plugin is a package implementing the interface, an exported `Config` struct with YAML tags, and one entry in the table for that part in `main`.

## Memory store

The `sqlite` store opened at `:memory:`: the local profile's store, the same code as the durable store under `/data` with nothing kept past exit. Not a test double.

## Managed agent

An agent whose operational key and status documents the registry hosts on the agent's behalf under a zone the registry controls. The main path here.

## Self-managed agent

An agent that hosts its own operational key and the registry verifies by fetching from the agent's host. Optional, off by default.

## Managed zone

A DNS zone the registry publishes into and serves documents for. An operator configures one.

## Entity key

The key of the accountable entity named by `gi`, which signs the `_dnsid` record. Here, one per managed zone. _Avoid_: owner key, org key.

## Operational key

The agent's own signing key, published as its JWKS and proven by answering the challenge. _Avoid_: agent key, public key (ambiguous).

## Challenge

A nonce the registry issues at registration that the agent signs with its operational key. Answering it moves the agent from PROVISIONING to ACTIVE; not answering leaves it published but unverified. The agent keeps the answered challenge, so the same answer is accepted again.

## Scenario

One ordered sequence of conformance steps against a registry, with a stable ID and a single suite.

## Suite

A named group of scenarios a registry implementation adopts as a unit: `spec` for what the draft requires, the others for compatibility with this server's reference contract.
