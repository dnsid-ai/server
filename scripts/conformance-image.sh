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

# Run every conformance suite against a dnsid-server image.
#
# Usage: scripts/conformance-image.sh IMAGE [REPORT.md]
#
# Waits for health, runs the suites, writes a Markdown report and exits
# with the runner's code. Containers and volumes are removed on exit.
#
# DNSID_CONFORMANCE_CONFIG mounts a server config; token auth is detected.
# DNSID_CONFORMANCE_ZONE must match the server's registration zone.
# DNSID_CONFORMANCE_COMPOSE selects compose.yaml with CoreDNS and Caddy.
# DNSID_CONFORMANCE_REMOTE_TLOG adds the remote tlog and witness overlay,
# generating fresh keys and refusing existing dev/remote-tlog/state/.
# DNSID_TLOG_SOURCE selects the tlog checkout (default ../tlog).
# DNSID_CONFORMANCE_DOCKER_ARGS adds docker run arguments, split on spaces,
# such as a host the container must reach.
# DNSID_CONFORMANCE_ABOUT, when set, goes under the report's heading.

set -euo pipefail

IMAGE="${1:?usage: $0 IMAGE [REPORT.md]}"
REPORT="${2:-bin/conformance-report.md}"
NAME="dnsid-conformance-target-$$"
PORT="${DNSID_CONFORMANCE_PORT:-8080}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

go build -o bin/dnsid-conformance ./cmd/dnsid-conformance

cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "--- server logs ---" >&2
    logs >&2 || true
  fi
  "${stop[@]}" >/dev/null 2>&1 || true
}

base_url="http://localhost:$PORT"
runner_args=(--no-colors --format "dnsid-pretty,dnsid-markdown:$REPORT")
# DNSID_CONFORMANCE_ZONE is the zone the runner registers under, the
# runner's default when unset; it must match the server's zone.
if [ -n "${DNSID_CONFORMANCE_ZONE:-}" ]; then
  runner_args+=(--zone "$DNSID_CONFORMANCE_ZONE")
fi
if [ -n "${DNSID_CONFORMANCE_REMOTE_TLOG:-}" ]; then
  DNSID_CONFORMANCE_COMPOSE=1
fi
if [ -n "${DNSID_CONFORMANCE_COMPOSE:-}" ]; then
  export DNSID_SERVER_IMAGE="$IMAGE" DNSID_PORT="$PORT" DNSID_DNS_PORT="${DNSID_CONFORMANCE_DNS_PORT:-15353}"
  # The compose server holds a second zone, apex.example.test, and its
  # external URL is an IP literal, so the apex scenarios can run too.
  runner_args+=(--resolver "127.0.0.1:$DNSID_DNS_PORT" --apex-zone apex.example.test)
  # Caddy serves the external URL, https://127.0.0.1 in dev/config.yaml.
  base_url="https://127.0.0.1"
  compose=(docker compose -p "$NAME" -f compose.yaml)
  if [ -n "${DNSID_CONFORMANCE_REMOTE_TLOG:-}" ]; then
    compose+=(-f compose.remote-tlog.yaml)
  fi
  logs() { "${compose[@]}" logs --no-color; }
  stop=("${compose[@]}" down -v)
  trap 'cleanup' EXIT
  if [ -n "${DNSID_CONFORMANCE_REMOTE_TLOG:-}" ]; then
    go run ./dev/remote-tlog "$base_url/tlog"
    "${compose[@]}" build tlog witness
  fi
  "${compose[@]}" up -d --no-build >/dev/null
  # Caddy writes its CA's root when it starts; the wait is the health one's.
  copied=""
  for _ in $(seq 1 40); do
    if "${compose[@]}" cp caddy:/data/caddy/pki/authorities/local/root.crt bin/caddy-root.crt >/dev/null 2>&1; then
      copied=1
      break
    fi
    sleep 0.5
  done
  if [ -z "$copied" ]; then
    echo "Caddy's root never appeared" >&2
    logs >&2 || true
    exit 1
  fi
  export SSL_CERT_FILE="$REPO_ROOT/bin/caddy-root.crt"
else
  run_args=(-d --rm --name "$NAME" -p "$PORT:8080")
  read -r -a extra <<<"${DNSID_CONFORMANCE_DOCKER_ARGS:-}"
  run_args+=(${extra[@]+"${extra[@]}"})
  if [ -n "${DNSID_CONFORMANCE_CONFIG:-}" ]; then
    config="$(cd "$(dirname "$DNSID_CONFORMANCE_CONFIG")" && pwd)/$(basename "$DNSID_CONFORMANCE_CONFIG")"
    run_args+=(-v "$config:/etc/dnsid/config.yaml:ro" -e DNSID_CONFIG=/etc/dnsid/config.yaml)
  fi
  logs() { docker logs "$NAME"; }
  stop=(docker stop "$NAME")
  trap 'cleanup' EXIT
  docker run "${run_args[@]}" "$IMAGE" >/dev/null
fi

# Wait for the server to answer health, the earliest answer it gives.
# Waiting for the port is not enough: Docker's proxy accepts a connection
# before the container listens and then resets it, and the runner reports
# a reset as the target's behaviour.
healthy=
for _ in $(seq 1 40); do
  if curl --connect-timeout 1 --max-time 2 -fsS -o /dev/null "http://localhost:$PORT/health"; then
    healthy=1
    break
  fi
  sleep 0.5
done
if [ -z "$healthy" ]; then
  echo "Server did not become healthy; conformance suites were not run." >&2
  exit 1
fi

# A server running the token authenticator has written both tokens by
# the time it answers health.
if [ -n "${DNSID_CONFORMANCE_CONFIG:-}" ] && [ -z "${DNSID_CONFORMANCE_COMPOSE:-}" ] &&
  docker exec "$NAME" test -f /data/api.token; then
  runner_args+=(--token "$(docker exec "$NAME" cat /data/api.token)" --admin-token "$(docker exec "$NAME" cat /data/admin.token)")
fi

set +e
bin/dnsid-conformance --base-url "$base_url" "${runner_args[@]}"
rc=$?
checks=()
if [ -n "${DNSID_CONFORMANCE_COMPOSE:-}" ]; then
  # The spec suite for an agent in a zone the Caddyfile never names, and
  # for one two labels under the zone; each name gets its own certificate.
  for agents_under in apex.example.test deep.test; do
    echo "--- spec suite for an agent under $agents_under ---"
    extra_report="${REPORT%.md}-spec-$agents_under.md"
    outcome=PASS
    bin/dnsid-conformance --base-url "$base_url" --resolver "127.0.0.1:$DNSID_DNS_PORT" --zone "$agents_under" --no-colors \
      --format "dnsid-pretty,dnsid-markdown:$extra_report" spec || { outcome=FAIL; rc=1; }
    tally="$(grep -m1 -E '^[0-9]+ scenarios: ' "$extra_report" 2>/dev/null || echo "no report")"
    checks+=("- $outcome: the spec suite for an agent under \`$agents_under\`, $tally")
  done
  # The ask route says yes to an ACTIVE agent on the server's own port,
  # and both of Caddy's public sites refuse the path: the API's, and the
  # on-demand one, which an unlisted Host that is no agent's reaches.
  active="$(curl -fsS "http://localhost:$PORT/v2/agent?state=ACTIVE&limit=1" | jq -r '.agents[0].fqdn')"
  direct="$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/tls-ask?domain=$active")"
  api="$(curl -s --cacert "$SSL_CERT_FILE" -o /dev/null -w '%{http_code}' "https://127.0.0.1/tls-ask?domain=$active")"
  other="$(curl -s --cacert "$SSL_CERT_FILE" -H "Host: not-an-agent.test" -o /dev/null -w '%{http_code}' "https://127.0.0.1/tls-ask?domain=$active")"
  outcome=PASS
  if [ "$direct" != 200 ] || [ "$api" != 404 ] || [ "$other" != 404 ]; then
    outcome=FAIL
    rc=1
  fi
  checks+=("- $outcome: the ask route for \`$active\` answers $direct from the server, want 200, and $api and $other through Caddy's API and on-demand sites, want 404")
fi
set -e

# A check outside the suites is a line of its own at the report's end, so
# scripts/conformance-comment.sh can fail the profile on it.
if [ "${#checks[@]}" -gt 0 ]; then
  printf '%s\n' "${checks[@]}"
  if [ -f "$REPORT" ]; then
    { printf '\n## Checks outside the suites\n\n'; printf '%s\n' "${checks[@]}"; } >>"$REPORT"
  fi
fi

if [ -n "${DNSID_CONFORMANCE_ABOUT:-}" ] && [ -f "$REPORT" ]; then
  { head -n 2 "$REPORT"; printf '%s\n\n' "$DNSID_CONFORMANCE_ABOUT"; tail -n +3 "$REPORT"; } >"$REPORT.tmp"
  mv "$REPORT.tmp" "$REPORT"
fi
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$REPORT" >>"$GITHUB_STEP_SUMMARY"
fi
exit "$rc"
