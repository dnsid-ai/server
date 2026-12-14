# Contributing

## Development

```bash
make lint test
make vuln     # govulncheck: known vulnerabilities the code calls
make build   # bin/dnsid-server
make image   # the container image, then: docker run -p 127.0.0.1:8080:8080 dnsid-server:dev
```

Go's version comes from `go.mod`. golangci-lint's version is pinned in the `Makefile` and runs through `go run`, so nothing else needs installing.

The postgres store's tests need a Postgres server: set `DNSID_TEST_POSTGRES` to a `postgres://` URL for a user that can create and drop databases, or have Docker running and they start `postgres:18-alpine` themselves. Each test gets a database of its own. With neither, they fail.

## Pull requests

- Branch off `main`; open a PR against `main`.
- Each PR is one testable step and lands with the test or check that proves it.
- A code owner must approve, and every conversation must be resolved, before merge.
- Before 1.0 a breaking change is a minor version bump with no compatibility shim.

## Third-party notices

CI regenerates `THIRD_PARTY_NOTICES` and fails when it differs from the committed file. After changing dependencies, run `make notices` and commit the result.

## License headers

Go files, shell scripts and the Dockerfile start with the Apache 2.0 header. After you add one of these files, run `make headers`. CI fails when a committed file lacks the header.
