#!/usr/bin/env bash
# Run every conformance suite against a dnsid-server image.
#
# Usage: scripts/conformance-image.sh IMAGE [REPORT.md]
#
# Starts the image with anonymous access and a managed zone (override the
# zone with DNSID_CONFORMANCE_ZONE), waits for it to come up (the runner
# exits 2 while the target is unreachable), runs every suite with
# --release, prints the Markdown report and exits with the runner's code.
# CI calls this instead of a curl smoke test and posts the report on the
# pull request.

set -euo pipefail

IMAGE="${1:?usage: $0 IMAGE [REPORT.md]}"
REPORT="${2:-bin/conformance-report.md}"
NAME="dnsid-conformance-target-$$"
PORT="${DNSID_CONFORMANCE_PORT:-8080}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

go build -o bin/dnsid-conformance ./cmd/dnsid-conformance

# The suites register agents, so the server needs a managed zone and, with
# no API keys yet, anonymous access. Both are the local profile's settings.
ZONE="${DNSID_CONFORMANCE_ZONE:-agents.example.test}"
docker run -d --rm --name "$NAME" -p "$PORT:8080" "$IMAGE" \
  dnsid-server serve --allow-insecure-anonymous --zone "$ZONE" >/dev/null
trap 'docker stop "$NAME" >/dev/null 2>&1 || true' EXIT

rc=2
for _ in $(seq 1 40); do
  set +e
  bin/dnsid-conformance --base-url "http://localhost:$PORT" --release --format markdown --output "$REPORT"
  rc=$?
  set -e
  if [ "$rc" -ne 2 ]; then
    break
  fi
  sleep 0.5
done

cat "$REPORT"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$REPORT" >>"$GITHUB_STEP_SUMMARY"
fi
if [ "$rc" -ne 0 ]; then
  echo "--- server logs ---" >&2
  docker logs "$NAME" >&2 || true
fi
exit "$rc"
