#!/usr/bin/env bash
# Run every conformance suite against a dnsid-server image.
#
# Usage: scripts/conformance-image.sh IMAGE [REPORT.md]
#
# Starts the image, waits for it to answer health, runs every suite with
# --release, prints the Markdown report and exits with the runner's code.
# CI calls this instead of a curl smoke test and posts the report on the
# pull request.
#
# With DNSID_CONFORMANCE_CONFIG naming a configuration file, the file is
# mounted into the container and the server runs with it; otherwise the
# server runs the local profile. CI runs once each way, so every store
# profile is exercised.

set -euo pipefail

IMAGE="${1:?usage: $0 IMAGE [REPORT.md]}"
REPORT="${2:-bin/conformance-report.md}"
NAME="dnsid-conformance-target-$$"
PORT="${DNSID_CONFORMANCE_PORT:-8080}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

go build -o bin/dnsid-conformance ./cmd/dnsid-conformance

run_args=(-d --rm --name "$NAME" -p "$PORT:8080")
if [ -n "${DNSID_CONFORMANCE_CONFIG:-}" ]; then
  config="$(cd "$(dirname "$DNSID_CONFORMANCE_CONFIG")" && pwd)/$(basename "$DNSID_CONFORMANCE_CONFIG")"
  run_args+=(-v "$config:/etc/dnsid/config.yaml:ro" -e DNSID_CONFIG=/etc/dnsid/config.yaml)
fi
docker run "${run_args[@]}" "$IMAGE" >/dev/null
trap 'docker stop "$NAME" >/dev/null 2>&1 || true' EXIT

# Wait for the server to answer health, the earliest answer it gives.
# Waiting for the port is not enough: Docker's proxy accepts a connection
# before the container listens and then resets it, and the runner reports
# a reset as the target's behaviour, which is a FAIL, where it reports a
# refused connection as unreachable and exits 2.
for _ in $(seq 1 40); do
  if curl -fsS -o /dev/null "http://localhost:$PORT/health"; then
    break
  fi
  sleep 0.5
done

set +e
bin/dnsid-conformance --base-url "http://localhost:$PORT" --release --format markdown --output "$REPORT"
rc=$?
set -e

cat "$REPORT"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$REPORT" >>"$GITHUB_STEP_SUMMARY"
fi
if [ "$rc" -ne 0 ]; then
  echo "--- server logs ---" >&2
  docker logs "$NAME" >&2 || true
fi
exit "$rc"
