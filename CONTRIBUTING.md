# Contributing

## Development

```bash
make lint test
make vuln     # govulncheck: known vulnerabilities the code calls
make build   # bin/dnsid-server
make image   # the container image, then: docker run -p 8080:8080 dnsid-server:dev
```

Go's version comes from `go.mod`. golangci-lint's version is pinned in the `Makefile` and runs through `go run`, so nothing else needs installing.

## Pull requests

- Branch off `main`; open a PR against `main`.
- Each PR lands something testable, with the test. See `docs/implementation-plan.md`.
- A code owner must approve, and every conversation must be resolved, before merge.
- Before 1.0 a breaking change is a minor version bump with no compatibility shim.

## Third-party notices

CI regenerates `THIRD_PARTY_NOTICES` and fails when it differs from the committed file. After changing dependencies, run `make notices` and commit the result.

Every source file starts with the Apache 2.0 header. Run `make headers` after adding a file; CI fails when a committed file lacks it.
