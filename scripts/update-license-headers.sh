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

# Add the Apache 2.0 header to each Go file, shell script and Dockerfile that
# lacks one. addlicense skips generated Go files and any file whose first
# lines already mention copyright or SPDX.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

go run github.com/google/addlicense@v1.2.0 \
  -c "Known Systems AI, Inc." \
  -l apache \
  -ignore '**/*.yaml' \
  -ignore '**/*.yml' \
  -ignore '**/node_modules/**' \
  -ignore '**/.venv/**' \
  "$@" .
