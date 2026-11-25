// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package buildinfo carries the version and commit stamped into a binary at
// build time through -ldflags (see the Makefile's GO_LDFLAGS).
package buildinfo

// Version is the binary version. "dev" for unstamped local builds.
var Version = "dev"

// Commit is the short hash of the commit the binary was built from.
// "unknown" for unstamped local builds.
var Commit = "unknown"
