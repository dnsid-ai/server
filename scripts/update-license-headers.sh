#!/usr/bin/env bash
# Add the Apache 2.0 header to every source file that lacks one. addlicense
# skips generated Go files and leaves files that already carry a copyright line.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

go run github.com/google/addlicense@v1.2.0 \
  -c "Known Systems AI, Inc." \
  -l apache \
  -y 2026 \
  -ignore '**/*.yaml' \
  -ignore '**/*.yml' \
  "$@" .
