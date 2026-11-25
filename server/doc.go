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

// Package server is the HTTP surface of the Open DNSid Server.
//
// It translates requests into calls on the packages it is handed through
// Deps and writes the results back as JSON. It holds no domain logic; the
// composition root (cmd/dnsid-server) chooses the concrete values and hands
// them to New.
//
// The reference contract is described by api/openapi.yaml (ADR 0002). Its
// types, the StrictServerInterface and the route registration are generated
// into the generated package, and the handlers are the methods of server
// that implement that interface. New is the only entry point. The spec
// surface is hand-written.
package server
