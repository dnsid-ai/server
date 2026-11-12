FROM --platform=$BUILDPLATFORM golang:1.26.10-alpine AS builder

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

FROM alpine:3.24 AS runtime
RUN apk add --no-cache ca-certificates
VOLUME /data
EXPOSE 8080
CMD ["dnsid-server", "serve"]

# The runtime stage with a static binary built outside the image. Build it
# with a context holding the binary, LICENSE.txt, NOTICE and
# THIRD_PARTY_NOTICES, as make image-prebuilt arranges.
FROM runtime AS prebuilt
COPY dnsid-server /usr/local/bin/dnsid-server
COPY LICENSE.txt NOTICE THIRD_PARTY_NOTICES /usr/share/doc/dnsid-server/

FROM runtime
COPY --from=builder /out/dnsid-server /usr/local/bin/dnsid-server
COPY LICENSE.txt NOTICE THIRD_PARTY_NOTICES /usr/share/doc/dnsid-server/
