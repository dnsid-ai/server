#!/usr/bin/env bash
# Run every conformance suite against a dnsid-server image, once per store.
#
# Usage: scripts/conformance-image.sh IMAGE [REPORT_PREFIX]
#
# For each store profile (memory, then sqlite; override the list with
# DNSID_CONFORMANCE_STORES) the script starts the image with a bootstrap
# admin key it generates, a managed zone (DNSID_CONFORMANCE_ZONE) and
# DNSID_STORE set to the profile, waits for /health to answer (Docker's port proxy accepts a
# connection before the container listens, so the runner alone cannot tell
# "not up yet" from a broken target), runs every suite with --release and
# prints the Markdown report. The sqlite run mounts a fresh named volume at /data, which is
# where the container writes its database. Reports land at
# <REPORT_PREFIX>-<store>.md, by default bin/conformance-report-<store>.md.
# The exit code is the first non-zero runner code, so one red store fails
# the job. CI calls this instead of a curl smoke test and posts the reports
# on the pull request.

set -euo pipefail

IMAGE="${1:?usage: $0 IMAGE [REPORT_PREFIX]}"
REPORT_PREFIX="${2:-bin/conformance-report}"
PORT="${DNSID_CONFORMANCE_PORT:-8080}"
DNS_PORT="${DNSID_CONFORMANCE_DNS_PORT:-1053}"
STORES="${DNSID_CONFORMANCE_STORES:-memory sqlite}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

go build -o bin/dnsid-conformance ./cmd/dnsid-conformance

# The suites register agents and manage keys, so the server needs a managed
# zone and an admin key the runner knows. The key is random per run and
# handed to both sides; nothing is written to disk.
ZONE="${DNSID_CONFORMANCE_ZONE:-agents.example.test}"
KEY="$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"

NAME=""
VOLUME=""
cleanup() {
  if [ -n "$NAME" ]; then
    # rm -f removes the container before returning, so the volume it used
    # can be removed right after; stop with --rm would race that.
    docker rm -f "$NAME" >/dev/null 2>&1 || true
  fi
  if [ -n "$VOLUME" ]; then
    docker volume rm "$VOLUME" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# run_store STORE REPORT runs every suite against a container on STORE and
# writes REPORT. It returns the runner's exit code.
run_store() {
  local store="$1" report="$2" rc=2
  NAME="dnsid-conformance-$store-$$"
  local -a mount=()
  if [ "$store" = sqlite ]; then
    VOLUME="dnsid-conformance-data-$$"
    docker volume create "$VOLUME" >/dev/null
    mount=(-v "$VOLUME:/data")
  fi
  # The base URL is what the runner sees, so the issuer and the checkpoint
  # origin agree with it whatever host port is mapped.
  # The spec suite reads each agent's record through the server's own
  # nameserver, published on a second port for UDP and TCP.
  docker run -d --rm --name "$NAME" -p "$PORT:8080" \
    -p "$DNS_PORT:1053/udp" -p "$DNS_PORT:1053/tcp" \
    -e "DNSID_STORE=$store" -e "DNSID_BASE_URL=http://localhost:$PORT" \
    -e "DNSID_DNS_LISTEN=:1053" \
    ${mount[@]+"${mount[@]}"} "$IMAGE" \
    dnsid-server serve --bootstrap-admin-key "$KEY" --zone "$ZONE" >/dev/null

  for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null "http://localhost:$PORT/health"; then
      break
    fi
    sleep 0.5
  done
  if bin/dnsid-conformance --base-url "http://localhost:$PORT" --api-key "$KEY" --resolver "127.0.0.1:$DNS_PORT" --release --format markdown --output "$report"; then
    rc=0
  else
    rc=$?
  fi

  echo "## Store: $store"
  echo
  cat "$report"
  echo
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    { echo "## Store: $store"; echo; cat "$report"; echo; } >>"$GITHUB_STEP_SUMMARY"
  fi
  if [ "$rc" -ne 0 ]; then
    echo "--- server logs (store=$store) ---" >&2
    docker logs "$NAME" >&2 || true
  fi
  cleanup
  NAME=""
  VOLUME=""
  return "$rc"
}

final=0
for store in $STORES; do
  if run_store "$store" "$REPORT_PREFIX-$store.md"; then
    rc=0
  else
    rc=$?
  fi
  if [ "$final" -eq 0 ]; then
    final="$rc"
  fi
done
exit "$final"
