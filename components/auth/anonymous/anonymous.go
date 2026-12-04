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

// Package anonymous is the authenticator plugin that accepts every
// request.
package anonymous

import (
	"log/slog"
	"net/http"

	"github.com/dnsid-ai/server/server"
)

// Anonymous is the authenticator that accepts every request as the
// principal named "anonymous", with the admin role. It is the plugin
// selected by auth: {name: anonymous} in the configuration file and what
// the local profile runs with. It gives everyone who can reach the server the whole
// of /v2, so a deployment selects it only behind something that has
// already decided who can reach the server.
type Anonymous struct{}

// Config is the anonymous block of the configuration file (ADR 0003). It
// has no settings yet; it exists so that a key under the block is refused
// the way every plugin's unknown key is.
type Config struct{}

// ApplyLogger warns on logger that every request is accepted.
func (Anonymous) ApplyLogger(logger *slog.Logger) {
	logger.Warn("auth is anonymous: every request under /v2 or to /metrics is accepted as an admin without a credential")
}

// Authenticate implements server.Authenticator.
func (Anonymous) Authenticate(*http.Request) (*server.Principal, error) {
	return &server.Principal{Name: "anonymous", Role: server.RoleAdmin}, nil
}
