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
# Starts the image, waits for it to answer health, runs every suite,
# prints the dnsid-pretty report, writes the dnsid-markdown one to the
# report path and exits with the runner's code. CI calls this instead of
# a curl smoke test and posts the Markdown report on the pull request.
#
# With DNSID_CONFORMANCE_CONFIG naming a configuration file, the file is
# mounted into the container and the server runs with it, and when the
# file selects the token authenticator the runner gets the tokens the
# server wrote under /data; otherwise the server runs the local profile.
# With DNSID_CONFORMANCE_COMPOSE set, the image runs under compose.yaml
# instead, beside CoreDNS, with the zonefile plugin, and CoreDNS is the
# runner's resolver, so the spec suite and SDK-managed key rotation run
# too; the other profiles publish into the memory provider, which no resolver
# serves, so they run the reference suites with SDK-managed rotation skipped.
# CI runs each way, so every profile is exercised.
# DNSID_CONFORMANCE_REMOTE_TLOG adds compose.remote-tlog.yaml, generates
# fresh keys (refusing existing state), and builds tlog and witness from
# DNSID_TLOG_SOURCE.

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

runner_args=(--base-url "http://localhost:$PORT" --no-colors --format "dnsid-pretty,dnsid-markdown:$REPORT")
# DNSID_CONFORMANCE_ZONE is the zone the runner registers under, the
# runner's default when unset; it must match the server's zone.
if [ -n "${DNSID_CONFORMANCE_ZONE:-}" ]; then
  runner_args+=(--zone "$DNSID_CONFORMANCE_ZONE")
fi
if [ -n "${DNSID_CONFORMANCE_COMPOSE:-}" ] || [ -n "${DNSID_CONFORMANCE_REMOTE_TLOG:-}" ]; then
  export DNSID_SERVER_IMAGE="$IMAGE" DNSID_PORT="$PORT" DNSID_DNS_PORT="${DNSID_CONFORMANCE_DNS_PORT:-15353}"
  # The compose server holds a second zone, apex.example.test, and its
  # external URL is an IP literal, so the apex scenarios can run too.
  runner_args+=(--resolver "127.0.0.1:$DNSID_DNS_PORT" --apex-zone apex.example.test)
  compose=(docker compose -p "$NAME" -f compose.yaml)
  if [ -n "${DNSID_CONFORMANCE_REMOTE_TLOG:-}" ]; then
    compose+=(-f compose.remote-tlog.yaml)
  fi
  logs() { "${compose[@]}" logs --no-color; }
  stop=("${compose[@]}" down -v)
  trap 'cleanup' EXIT
  if [ -n "${DNSID_CONFORMANCE_REMOTE_TLOG:-}" ]; then
    go run ./dev/remote-tlog "https://127.0.0.1:$PORT/tlog"
    "${compose[@]}" build tlog witness
  fi
  "${compose[@]}" up -d --no-build >/dev/null
else
  run_args=(-d --rm --name "$NAME" -p "$PORT:8080")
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
bin/dnsid-conformance "${runner_args[@]}"
rc=$?
set -e

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$REPORT" >>"$GITHUB_STEP_SUMMARY"
fi
exit "$rc"
