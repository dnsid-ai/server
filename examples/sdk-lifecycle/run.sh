#!/usr/bin/env bash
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

# Starts the stack, runs one SDK's example against it (go, py or ts;
# go by default) and removes the stack.
set -euo pipefail
cd "$(dirname "$0")"

case "${1:-go}" in
go) run=(go run .) ;;
py) run=(uv run main.py) ;;
ts) run=(sh -c 'npm ci -s && npm start -s') ;;
*) echo "usage: $0 [go|py|ts]" >&2; exit 2 ;;
esac

trap 'docker compose down -v; rm -f caddy-root.crt dnsid-go/my-agent.jwk dnsid-py/py-agent.json* dnsid-ts/ts-agent.json' EXIT
docker compose up -d --build

until curl -fs http://127.0.0.1:8080/health >/dev/null; do
	sleep 1
done

until docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt caddy-root.crt 2>/dev/null; do
	sleep 1
done

(cd "dnsid-${1:-go}" &&
DNSID_DNS_SERVER=127.0.0.1:15353 \
DNSID_CA_BUNDLE=../caddy-root.crt \
DNSID_PRIVATE_HOSTS=.test \
DNSID_LOG_POLICY_URL=https://registry.test/tlog/dnsid-policy \
	"${run[@]}")
