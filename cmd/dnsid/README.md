# dnsid

The `dnsid` command operates one agent against any registry that speaks the reference contract: it registers the agent, reads its status, answers its challenge, lists its events, and retires or revokes it. It is the shell's view of the agent-side steps the conformance runner performs in Go.

The command holds the agent's operational key in a key file that dnsid-go writes and reads, and reaches the registry through the generated `client` package, so every request it makes is one the contract in `api/openapi.yaml` describes.

## Touchpoints

- **Imports**: `client` (the generated client of the reference contract), `buildinfo`, `github.com/dnsid-ai/dnsid-go` (key generation, the key file, signing), `github.com/urfave/cli/v3` (flags). Nothing from `server` or `registry`: the command knows only what any client knows.
- **Imported by**: nothing.
- **Interfaces**: implements none.
- **Flags and environment**: the tables below. A flag on the command line wins over its environment variable.

## Flags

Global flags go before or after the command name.

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--registry` | `DNSID_REGISTRY` | none, required | Origin of the registry's reference API, such as `http://localhost:8080`. Scheme and host, no path. |
| `--api-key` | `DNSID_API_KEY` | none | Sent as `Authorization: Bearer` on every request. A registry that requires a key answers `unauthenticated` without one. |
| `--key-file` | `DNSID_KEY_FILE` | `dnsid-key.json` | The agent's operational key: `register` writes it, `challenge` reads it. The file is dnsid-go's local key store, a private JWK with mode 0600. |
| `--json` | `DNSID_JSON` | off | Print the registry's documents as JSON instead of text. |

## Commands

| Command | Does | Prints |
|---|---|---|
| `register [NAME]` | Generates an Ed25519 operational key into the key file, refusing to overwrite an existing one, and registers a managed agent: `NAME` below the registry's zone when given, otherwise a name the registry picks. When the registry refuses, the key file is removed again. | The key file's path and the agent's status document: FQDN, status `VERIFICATION`, state `PROVISIONING`, the challenge nonce and when it expires. With `--json`: `{"key_file": ..., "agent": <status document>}`. |
| `status FQDN` | Reads the agent's status document. | FQDN, status, state, last transition, the challenge while there is one, the revocation reason once revoked, the operational key URL and the status URL. With `--json`: the document as the registry sent it. |
| `challenge FQDN` | Reads the outstanding challenge, signs the nonce with the key file's key and submits the answer. An agent with no challenge outstanding is an error. | The status document afterwards: `READY` and `ACTIVE` once the registry accepted the answer. |
| `events FQDN [--limit N] [--cursor C]` | Lists the agent's lifecycle events, newest first, `--limit` per page (default 50). | One line per event: id, time, type, the transition, the reason and the actor; a `more: --cursor` line when a page follows. With `--json`: the page as sent. |
| `retire FQDN` | Retires an active agent. Running it again on a retired agent succeeds and changes nothing. | FQDN, status `RETIRED` and the registry's note. |
| `revoke FQDN [--reason R]` | Revokes an agent that is not yet terminal. `--reason` is `owner_request` (the default) or `key_compromise`, the values the contract takes; the registry maps them onto the draft's reason codes. | FQDN, status `REVOKED` and the registry's note. |

`dnsid --version` prints the version and commit `buildinfo` was built with. `dnsid COMMAND --help` prints a command's flags.

## Exit codes

| Code | When |
|---|---|
| 0 | The registry did what was asked. |
| 1 | The registry refused, or something local failed. A refusal is printed as `dnsid: <code>: <message>`, the stable code and message of the registry's error document; with `--json` the document itself, `{"error": ..., "message": ...}`, goes to stdout instead. A local failure, such as a key file that exists or cannot be read, is printed on stderr. |
| 2 | The registry could not be reached: the name did not resolve, nothing accepted the connection or it did not answer within 30 seconds. With `--json` the same shape with the code `unreachable`. |
| 64 | Bad flags or arguments: no `--registry`, a registry that is not an http or https origin, an unknown command or flag, a missing `FQDN`, a `--reason` outside the two values, `--limit` below 1. |
| 130 | Interrupted. |

An answer the registry gave that is not an error document, such as a proxy's HTML page, is exit 1 with the code `http_<status>` and the body as the message.

## Running

```
export DNSID_REGISTRY=http://localhost:8080 DNSID_API_KEY="$KEY" DNSID_KEY_FILE=./my-agent.key.json
dnsid register my-agent             # prints the FQDN and the challenge
dnsid challenge my-agent.agents.example.test
dnsid status my-agent.agents.example.test
dnsid events my-agent.agents.example.test
dnsid revoke --reason key_compromise my-agent.agents.example.test
dnsid --json status my-agent.agents.example.test | jq .protocolStatus.state
```

Against this server, start it with `dnsid-server serve --zone agents.example.test --bootstrap-admin-key "$KEY"` and use the same key; a registry run with `--allow-insecure-anonymous` needs no key.

## Tests

```
go test -race ./cmd/dnsid/
```

`main_test.go` builds `dnsid` and `dnsid-server` from the tree into a temporary directory, starts the server on a free port with the memory store and a known admin key, and runs the built command the way a script would, with the registry, key and key file in the environment: register, read the status, answer the challenge and see `READY`, list the events, revoke and see `REVOKED`, then register a second agent under a registry-chosen name and retire it. A second table pins the exit codes: usage errors, an unreachable registry, an unknown agent, a missing key and a missing key file. `go test -short` skips both, since they build and exec binaries.
