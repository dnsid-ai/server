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
	go vet ./...
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.1 run

fmt:
	go fmt ./...

image:
	docker build -t dnsid-server:dev .

notices:
	./scripts/generate-third-party-notices.sh

# Regenerate the reference contract's server and client code from
# api/openapi.yaml with the oapi-codegen pinned in go.mod (ADR 0002).
generate:
	go generate ./server ./client

.PHONY: all build install test lint fmt image notices generate
