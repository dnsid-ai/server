# Conformance corpus

Fixtures the conformance runner and its tests load by file name. `requests/` holds registration bodies that the step `it registers with the payload "<file>"` posts exactly as the file holds them. A body the runner does not build itself, such as one that is not JSON or that carries a private key, therefore reaches the registry unchanged. The outline in `features/core/agent-register.feature` says what each one must get. `keys/` mirrors `testkeys/keys/`, since the runner imports nothing of the server's; `TestCorpusKeysMirrorTestkeys` keeps the two directories identical, and `TestCorpusRequestsCarryTheirKeys` checks that each request carries the key its row here names.

To add a request, put the file here, describe it in the table, and give it a row in the outline. A file nobody posts fails `TestAgentRegisterCorpusPasses`.

## requests/

| File | What it sends |
|---|---|
| `register-private-key.json` | A managed registration with `keys/ed25519-a-private.json`: the private half of the key, which the registry must not accept or store. |
| `register-x25519.json` | `keys/x25519.json`: an OKP key on the wrong curve. |
| `register-p256.json` | `keys/p256.json`: an EC key, the wrong key type. |
| `register-noncanonical.json` | `keys/ed25519-noncanonical.json`: a point whose encoding is not canonical. |
| `register-identity.json` | `keys/ed25519-identity.json`: the identity point, a small-order key. |
| `register-bad-base64.json` | An Ed25519 key whose `x` is not base64url. |
| `register-no-x.json` | An Ed25519 key with `kty` and `crv` but no `x`. |
| `register-use-enc.json` | `keys/ed25519-a.json` with `use` set to `enc`: a key declared for something other than signing. |
| `register-no-key.json` | `managed: true` and nothing else. |
| `register-self-managed.json` | `managed: false` with a domain and `keys/ed25519-a.json`: a self-managed agent, which this server does not register. |
| `register-outside-zone.json` | `keys/ed25519-a.json` with a domain under `example.invalid`, which no registry's zone contains. |
| `register-invalid-domain.json` | `keys/ed25519-a.json` with a domain that is not a DNS name. |
| `register-capabilities-fragment.json` | `keys/ed25519-a.json` with a capabilities URL that carries a fragment. |
| `register-capabilities-http.json` | `keys/ed25519-a.json` with a capabilities URL over http rather than https. |
| `register-fractional-member.json` | `keys/ed25519-a.json` with an extra member `"foo":1.5`: a key the JWK parse accepts and the ISSUANCE entry's canonical JSON cannot carry. |
| `register-empty.txt` | An empty body. |
| `register-not-json.txt` | A body that is not JSON. |

## keys/

The files of `testkeys/keys/`, copied as they are. That directory's README says how they were made.

| File | What it is |
|---|---|
| `ed25519-a.json` | A public Ed25519 key as dnsid-go sends it: `kid` is its RFC 7638 thumbprint, `alg` is `EdDSA`, `use` is `sig`. |
| `ed25519-a-private.json` | The same key with its seed in `d`. |
| `ed25519-b.json` | A second key in the same shape. |
| `ed25519-d.json`, `ed25519-d-private.json` | A fourth key in the same shape, public and private. |
| `ed25519-bare.json` | A public Ed25519 key with only `kty`, `crv` and `x`. |
| `rfc8037-public.json`, `rfc8037-private.json` | The example key of RFC 8037 appendix A, public and private. The JWKS tests serve the public one as a key that is not the runner's. |
| `ed25519-identity.json` | The identity point, a small-order key for which a zero signature verifies over any message. |
| `ed25519-noncanonical.json` | The point y = 0 encoded as y = p, an encoding Ed25519 rejects as non-canonical. |
| `x25519.json` | The X25519 key of RFC 8037 appendix A: an OKP key on the wrong curve. |
| `p256.json` | The EC P-256 key of RFC 7515 appendix A: a key of the wrong type. |
| `logmethod-entity.json`, `logmethod-operational-1.json`, `logmethod-operational-2.json` | The entity key and the two operational keys of the c2sp-tlog log method's Section 20 vectors. |
