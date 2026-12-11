# Copyright 2026 Known Systems AI, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine AS builder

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

# The server runs as an unprivileged user that owns /data, so a new
# volume starts owned by it.
FROM alpine:3.24 AS runtime
RUN apk add --no-cache ca-certificates \
    && adduser -D -H -u 10001 -s /sbin/nologin dnsid \
    && mkdir /data && chown dnsid:dnsid /data
USER 10001:10001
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
