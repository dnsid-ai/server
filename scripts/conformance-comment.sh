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

# Write the conformance comment CI posts on a pull request.
#
# Usage: scripts/conformance-comment.sh DIR PROFILE... > comment.md
#
# Reads DIR/conformance-report-PROFILE.md for each profile, the
# dnsid-markdown report scripts/conformance-image.sh writes, and prints
# one folded section per profile: its summary is the profile's outcome,
# read from the report's tally and any "- FAIL: " line of a check outside
# the suites, and its body the report. A section is
# open only when the profile did not pass. MARKER, SHA and RUN_URL from
# the environment head the comment; the workflow finds its earlier
# comment by MARKER.

set -euo pipefail

DIR="${1:?usage: $0 DIR PROFILE...}"
shift

echo "${MARKER:?}"
echo "Conformance run of every suite against the image built from ${SHA:?} ([workflow run](${RUN_URL:?}))."

for profile in "$@"; do
  report="$DIR/conformance-report-$profile.md"
  if [ ! -f "$report" ]; then
    printf '\n<details open><summary>Profile %s: no report</summary>\n\n' "$profile"
    echo "The runner produced no report; the server did not start or the build failed. See the workflow run."
    printf '\n</details>\n'
    continue
  fi
  tally="$(grep -m1 -E '^[0-9]+ scenarios: ' "$report" || true)"
  if [ -z "$tally" ]; then
    outcome="FAIL, the report has no tally"
  elif grep -q '^- FAIL: ' "$report"; then
    outcome="FAIL, $tally, and a check outside the suites failed"
  elif [[ "$tally" == *" 0 failed, "* && "$tally" != *"not run"* ]]; then
    outcome="PASS, $tally"
  else
    outcome="FAIL, $tally"
  fi
  open=""
  [[ "$outcome" == PASS* ]] || open=" open"
  printf '\n<details%s><summary>Profile %s: %s</summary>\n\n' "$open" "$profile" "$outcome"
  # The heading would repeat once per profile, and the tally is in the summary.
  sed -E '1{/^# DNSid conformance report$/{N;d;};}; /^[0-9]+ scenarios: /{N;d;}' "$report"
  printf '\n</details>\n'
done
