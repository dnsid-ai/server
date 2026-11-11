GOLDFLAGS += -X github.com/dnsid-ai/server/buildinfo.Version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GOLDFLAGS += -X github.com/dnsid-ai/server/buildinfo.Commit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

all: build

build:
	go build -ldflags='$(GOLDFLAGS)' -o bin/ ./cmd/...

install:
	go install -ldflags='$(GOLDFLAGS)' ./cmd/...

test:
	go test -race ./...

lint:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run

# Known vulnerabilities in the Go version and the modules the code calls.
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

fmt:
	go fmt ./...

tidy:
	go mod tidy

# Regenerate the reference contract's types, handler interface and route
# registration from api/openapi.yaml into server/generated (ADR 0002). The output is
# committed; the repo-hygiene workflow fails when it is stale.
generate:
	go generate ./...

image:
	docker build -t dnsid-server:dev .

# The image the conformance workflow runs against: the Dockerfile's
# runtime over a binary built here with the Go build cache.
image-prebuilt:
	CGO_ENABLED=0 GOOS=linux go build -ldflags='-s -w $(GOLDFLAGS)' -o bin/image/dnsid-server ./cmd/dnsid-server
	cp LICENSE.txt NOTICE THIRD_PARTY_NOTICES bin/image/
	docker build --target prebuilt -t dnsid-server:dev -f Dockerfile bin/image

# The server beside CoreDNS from compose.yaml: the API on 127.0.0.1:8080
# and a resolver on 127.0.0.1:15353 serving the zones the server writes.
# down keeps the volume; docker compose down -v starts over.
# CONFORMANCE=1 then runs the conformance suites against the stack, the
# spec suite through CoreDNS and the apex scenario on the second zone the
# compose profile holds, and TUI=1 steps through it. The apex is
# registered once per volume.
DNSID_PORT ?= 8080
DNSID_DNS_PORT ?= 15353
export DNSID_PORT DNSID_DNS_PORT
COMPOSE ?= docker compose

up:
	$(COMPOSE) up -d --build
ifdef CONFORMANCE
	@for _ in $$(seq 1 40); do curl -fsS -o /dev/null "http://localhost:$(DNSID_PORT)/health" && break; sleep 0.5; done
	go run ./cmd/dnsid-conformance --base-url "http://localhost:$(DNSID_PORT)" --resolver "127.0.0.1:$(DNSID_DNS_PORT)" --apex-zone apex.example.test $(if $(TUI),--tui)
endif

down:
	$(COMPOSE) down

# Separate volumes prevent switching a registry between unrelated logs.
REMOTE_COMPOSE = docker compose -p dnsid-remote -f compose.yaml -f compose.remote-tlog.yaml
remote-tlog-init:
	go run ./dev/remote-tlog "https://127.0.0.1:$(DNSID_PORT)/tlog"

up-remote:
	@test -f dev/remote-tlog/state/server.yaml || $(MAKE) remote-tlog-init
	$(MAKE) up COMPOSE='$(REMOTE_COMPOSE)'

down-remote:
	$(REMOTE_COMPOSE) down

notices:
	./scripts/generate-third-party-notices.sh

# Add the Apache 2.0 header to source files that lack one; repo hygiene
# fails when a committed file is missing it.
headers:
	./scripts/update-license-headers.sh

.PHONY: all build install test lint vuln fmt tidy generate image image-prebuilt up down remote-tlog-init up-remote down-remote notices headers
