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

# check_repo_clean.sh — run the given make targets, then fail if they left the
# working tree dirty. Generated files (go generate, go mod tidy, THIRD_PARTY_NOTICES)
# are committed, so a fresh run must reproduce them byte-for-byte.
#
# Usage: scripts/check_repo_clean.sh <make-target> [<make-target> ...]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ $# -eq 0 ]]; then
  echo "usage: $(basename "$0") <make-target> [<make-target> ...]" >&2
  exit 2
fi

for target in "$@"; do
  echo "==> make $target"
  make "$target"

  if [[ -n "$(git status --porcelain)" ]]; then
    echo
    echo "Repo is dirty after running: make $*" >&2
    echo "Run these targets locally and commit the result." >&2
    echo
    git status --porcelain
    echo
    git --no-pager diff
    exit 1
  fi
done

echo "Repo is clean after running: make $*"
