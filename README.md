# Open DNSid Server

The server half of the [DNSid](https://github.com/dnsid-ai/dnsid-go) protocol: a registry that issues DNS-anchored identities to agents, publishes their signed `_dnsid` records, serves their status and key documents, and keeps a transparency log. Apache-2.0.

## Run

```bash
docker build -t dnsid-server:dev .
docker run --rm -p 8080:8080 dnsid-server:dev
curl -s localhost:8080/health
```

Or from source: `make build && bin/dnsid-server serve`. With no configuration file the server runs the local profile, SQLite at `:memory:`. With `serve --config FILE` (or `DNSID_CONFIG`) it reads one YAML file with a `name` and `config` block per replaceable part; see [docs/configuration.md](docs/configuration.md). Run `bin/dnsid-server serve --help` for the flags.

## Develop

```bash
make lint test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/](docs/).

## License

The server is licensed under the Apache License, Version 2.0; see [LICENSE.txt](LICENSE.txt) and [NOTICE](NOTICE). [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) holds the licenses and notices of the third-party software it includes.
