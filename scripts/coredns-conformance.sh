#!/usr/bin/env bash
# Run the conformance suites against a dnsid-server that publishes through
# the CoreDNS provider, with a CoreDNS container serving the written zone.
#
# Usage: scripts/coredns-conformance.sh [REPORT.md]
#
# Builds dnsid-server and dnsid-conformance, starts the server with
# --dns-provider coredns writing a zone file into a temporary directory,
# starts coredns/coredns with that directory mounted and a Corefile that
# serves the zone from it, checks over DNS that the container answers the
# zone's SOA and NS from the file the server wrote, then runs the runner
# against the server with the container as its resolver, so the spec
# suite reads the record the server published into the zone file through
# CoreDNS, and exits with the runner's code.
#
# Needs docker and dig. Exits 3, saying so, when either is missing.
#
# Environment: DNSID_ZONE (agents.example.test), COREDNS_IMAGE
# (coredns/coredns:1.13.1), DNSID_HTTP_PORT (20080), DNSID_DNS_PORT (20053).

set -euo pipefail

REPORT="${1:-bin/coredns-conformance-report.md}"
ZONE="${DNSID_ZONE:-agents.example.test}"
IMAGE="${COREDNS_IMAGE:-coredns/coredns:1.13.1}"
HTTP_PORT="${DNSID_HTTP_PORT:-20080}"
DNS_PORT="${DNSID_DNS_PORT:-20053}"
NAME="dnsid-coredns-$$"

for tool in docker dig; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "$tool is not installed; this script needs docker to run CoreDNS and dig to query it" >&2
    exit 3
  fi
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
mkdir -p "$(dirname "$REPORT")"

go build -o bin/dnsid-server ./cmd/dnsid-server
go build -o bin/dnsid-conformance ./cmd/dnsid-conformance

# The zone directory is bind-mounted into the container, which may run as
# another user, so it must be world-readable; mktemp makes it private.
STATE="$(mktemp -d)"
ZONES="$STATE/coredns"
mkdir -p "$ZONES"
chmod 755 "$STATE" "$ZONES"
SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  docker stop "$NAME" >/dev/null 2>&1 || true
  rm -rf "$STATE"
}
trap cleanup EXIT

# The server writes the zone file on open, so CoreDNS has a zone to load
# before any record is published.
bin/dnsid-server serve \
  --listen "127.0.0.1:$HTTP_PORT" \
  --store memory \
  --data "$STATE/data" \
  --dns-provider coredns \
  --zone "$ZONE" \
  --coredns-zone-file "$ZONES/$ZONE.zone" \
  --allow-insecure-anonymous \
  2>"$STATE/server.log" &
SERVER_PID=$!

for _ in $(seq 1 40); do
  if [ -s "$ZONES/$ZONE.zone" ]; then
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "dnsid-server exited before writing the zone file:" >&2
    cat "$STATE/server.log" >&2
    exit 1
  fi
  sleep 0.25
done
if [ ! -s "$ZONES/$ZONE.zone" ]; then
  echo "dnsid-server did not write $ZONES/$ZONE.zone" >&2
  cat "$STATE/server.log" >&2
  exit 1
fi
echo "--- zone file written by dnsid-server ---"
cat "$ZONES/$ZONE.zone"

# The directory, not the file, is mounted: every write replaces the file by
# rename, and a mount of the file itself would keep the old inode. The
# file plugin re-reads the zone when the SOA serial changes.
cat >"$STATE/Corefile" <<COREFILE
$ZONE {
    file /zones/$ZONE.zone {
        reload 2s
    }
    errors
    log
}
COREFILE

docker run -d --rm --name "$NAME" \
  -v "$ZONES:/zones:ro" \
  -v "$STATE/Corefile:/Corefile:ro" \
  -p "127.0.0.1:$DNS_PORT:53/udp" \
  -p "127.0.0.1:$DNS_PORT:53/tcp" \
  "$IMAGE" -conf /Corefile >/dev/null

query() { dig @127.0.0.1 -p "$DNS_PORT" +time=1 +tries=1 "$@"; }

# While the container starts, dig times out: it exits non-zero and prints
# the error on stdout, so the exit code, not the output, says whether
# there was an answer.
soa=""
for _ in $(seq 1 40); do
  if soa="$(query +short "$ZONE" SOA 2>/dev/null)" && [ -n "$soa" ]; then
    break
  fi
  soa=""
  sleep 0.5
done
echo "--- CoreDNS answers ---"
if [ -z "$soa" ]; then
  echo "CoreDNS did not answer the SOA of $ZONE from the written file" >&2
  docker logs "$NAME" >&2 || true
  exit 1
fi
echo "SOA $ZONE: $soa"
case "$soa" in
  "ns1.$ZONE. hostmaster.$ZONE. "*) ;;
  *) echo "SOA is not the one dnsid-server wrote (want ns1.$ZONE. hostmaster.$ZONE. ...)" >&2; exit 1 ;;
esac

ns="$(query +short "$ZONE" NS)"
echo "NS $ZONE: $ns"
if [ "$ns" != "ns1.$ZONE." ]; then
  echo "NS is not the one dnsid-server wrote (want ns1.$ZONE.)" >&2
  exit 1
fi

# An unpublished agent is NXDOMAIN, with the SOA in the authority section:
# the container is authoritative for the zone, not forwarding it.
if ! query "_dnsid.nobody.$ZONE" TXT | grep -q 'status: NXDOMAIN'; then
  echo "CoreDNS is not authoritative for $ZONE: an unknown name is not NXDOMAIN" >&2
  exit 1
fi
echo "TXT _dnsid.nobody.$ZONE: NXDOMAIN (authoritative)"

# The runner registers an agent through the API for the spec suite and
# reads its record back through CoreDNS: the server publishes into the
# zone file on registration and the file plugin reloads it. --resolver
# points the runner at the container; the record is also shown here once
# it is there, after the runner has registered the agent, which is why
# the TXT check follows the run.

rc=2
for _ in $(seq 1 40); do
  set +e
  bin/dnsid-conformance --base-url "http://127.0.0.1:$HTTP_PORT" --resolver "127.0.0.1:$DNS_PORT" --release --format markdown --output "$REPORT"
  rc=$?
  set -e
  if [ "$rc" -ne 2 ]; then
    break
  fi
  sleep 0.5
done

echo "--- conformance ---"
cat "$REPORT"
echo "--- records CoreDNS serves from the zone file ---"
grep -o '^_dnsid\.[^ ]*' "$ZONES/$ZONE.zone" | while read -r owner; do
  echo "TXT $owner: $(query +short "$owner" TXT | cut -c1-80)..."
done
if [ "$rc" -ne 0 ]; then
  echo "--- server log ---" >&2
  cat "$STATE/server.log" >&2
  echo "--- coredns log ---" >&2
  docker logs "$NAME" >&2 || true
fi
exit "$rc"
