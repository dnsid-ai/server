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

// Package tui steps through a conformance run at a terminal. It pauses
// the runner before each step, shows every request a step sent and what
// the registry answered, and reads the registry's state through its own
// HTTP surface, so it knows only what a client knows, as the runner does.
//
// It attaches to the runner through godog's scenario and step hooks
// (Stepper), an http.RoundTripper on the Target (Recorder) and a
// StateSource with the HTTP implementation as the default. Run wires the
// three to the model and returns godog's exit code.
package tui
