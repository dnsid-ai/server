FROM --platform=$BUILDPLATFORM golang:1.26.6-alpine AS builder

ARG BUILD_VERSION=dev
ARG BUILD_COMMIT=unknown
ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
    -ldflags="-s -w -X github.com/dnsid-ai/server/buildinfo.Version=$BUILD_VERSION -X github.com/dnsid-ai/server/buildinfo.Commit=$BUILD_COMMIT" \
    -o /out/dnsid-server ./cmd/dnsid-server

FROM alpine:3.24
RUN apk add --no-cache ca-certificates
COPY --from=builder /out/dnsid-server /usr/local/bin/dnsid-server
VOLUME /data
EXPOSE 8080
CMD ["dnsid-server", "serve"]
