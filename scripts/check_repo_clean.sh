#!/usr/bin/env bash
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
