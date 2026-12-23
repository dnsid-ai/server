# Test keys

Pre-generated JWKs the tests load by file name through the `testkeys` package. None of them is used outside tests. A test generates a key only when freshness is the point, such as the conformance runner's agent, which registers a new agent every scenario.

| File | What it is |
|---|---|
| `ed25519-a.json` | A public Ed25519 key as dnsid-go sends it: `kid` is its RFC 7638 thumbprint, `alg` is `EdDSA`, `use` is `sig`. The default operational key. |
| `ed25519-a-private.json` | The same key with its seed in `d`, for a test that signs or that sends a private key by mistake. |
| `ed25519-b.json` | A second key in the same shape, for a rotation or a key that is not the agent's. |
| `ed25519-c.json`, `ed25519-c-private.json` | A third key in the same shape, public and private, for a test that signs as a party other than the registry's entity and the agent. |
| `ed25519-d.json`, `ed25519-d-private.json` | A fourth key in the same shape, public and private, for an agent's second rotation. |
| `ed25519-bare.json` | A public Ed25519 key with only `kty`, `crv` and `x`, which the registry completes with a `kid` and an `alg`. |
| `rfc8037-public.json`, `rfc8037-private.json` | The example key of RFC 8037 appendix A, public and private. |
| `ed25519-identity.json` | The identity point, a small-order key for which a zero signature verifies over any message. |
| `ed25519-noncanonical.json` | The point y = 0 encoded as y = p, an encoding Ed25519 rejects as non-canonical. |
| `x25519.json` | The X25519 key of RFC 8037 appendix A: an OKP key on the wrong curve. |
| `p256.json` | The EC P-256 key of RFC 7515 appendix A, with only `kty`, `crv`, `x` and `y`: an ES256 key the registry completes with a `kid` and an `alg`. |
| `p256-a.json`, `p256-a-private.json` | A P-256 key as dnsid-go sends an ES256 key, public and private: `kid` is its RFC 7638 thumbprint, `alg` is `ES256`, `use` is `sig`. |
| `p384.json` | A public P-384 key: an EC key on a curve the registry does not take. |
| `oct.json` | A symmetric key, `kty` `oct`: a JWK that is no public signing key. |
| `p256-offcurve.json` | `p256-a.json`'s x with the last bit of y flipped, a point off the curve. |
| `logmethod-entity.json`, `logmethod-operational-1.json`, `logmethod-operational-2.json` | The entity key and the two operational keys of the c2sp-tlog log method's Section 20 vectors, with the vectors' `kid`s, for a test that reproduces the vectors' thumbprints and state hashes. |

To add a key, put the file here and describe it in the table. The `ed25519-*` keys were made once with `crypto/ed25519` and the `p256-a` and `p384` keys with `crypto/ecdsa`; nothing regenerates them.
