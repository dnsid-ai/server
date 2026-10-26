#!/usr/bin/env bash
# Write the conformance comment CI posts on a pull request.
#
# Usage: scripts/conformance-comment.sh DIR PROFILE... > comment.md
#
# Reads DIR/conformance-report-PROFILE.md for each profile, the
# dnsid-markdown report scripts/conformance-image.sh writes, and prints
# one line per profile with its outcome read from the report's tally,
# then each profile's report folded, open only when the profile did not
# pass. MARKER, SHA and RUN_URL from the environment head the comment;
# the workflow finds its earlier comment by MARKER.

set -euo pipefail

DIR="${1:?usage: $0 DIR PROFILE...}"
shift

echo "${MARKER:?}"
echo "Conformance run of every suite against the image built from ${SHA:?} ([workflow run](${RUN_URL:?}))."
echo

details=()
for profile in "$@"; do
  report="$DIR/conformance-report-$profile.md"
  if [ ! -f "$report" ]; then
    echo "- Profile $profile: no report; the server did not start or the build failed. See the workflow run."
    continue
  fi
  tally="$(grep -m1 -E '^[0-9]+ scenarios: ' "$report" || true)"
  if [ -z "$tally" ]; then
    outcome="FAIL, the report has no tally"
  elif [[ "$tally" == *" 0 failed, "* && "$tally" != *"not run"* ]]; then
    outcome="PASS, $tally"
  else
    outcome="FAIL, $tally"
  fi
  echo "- Profile $profile: $outcome"
  open=""
  [[ "$outcome" == PASS* ]] || open=" open"
  details+=("$(
    printf '<details%s><summary>Profile %s report</summary>\n\n' "$open" "$profile"
    # The heading would repeat once per profile; the tally line stays.
    sed '1{/^# DNSid conformance report$/{N;d;};}' "$report"
    printf '\n</details>'
  )")
done

for d in "${details[@]}"; do
  printf '\n%s\n' "$d"
done
