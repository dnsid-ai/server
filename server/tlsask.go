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

package server

import (
	"errors"
	"fmt"
	"net/http"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/registry"
)

// tlsAskPath is the ask route: the TLS proxy asks it whether to obtain a
// certificate for a name (ADR 0010). It is this server's own route, not
// part of the contract.
const tlsAskPath = "/tls-ask"

// tlsAsk answers GET /tls-ask?domain=<name> 200 with no body when name
// is an ACTIVE agent, and 404 not_found for any other name or none. It
// answers other methods 405, and a registry that cannot read the agent
// 500, which the proxy also takes as a refusal.
func (s *server) tlsAsk(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, apiError(codeMethodNotAllowed, "the ask route is read with GET"))
		return
	}
	if s.deps.Registry == nil {
		s.errs.responseError(w, r, errNoRegistry)
		return
	}
	domain := r.URL.Query().Get("domain")
	agent, err := s.deps.Registry.Get(r.Context(), domain)
	switch {
	case err == nil && agent.State == dnsidlog.AgentStateActive:
		w.WriteHeader(http.StatusOK)
	case err == nil, errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		writeJSON(w, http.StatusNotFound, apiError(codeNotFound, fmt.Sprintf("no ACTIVE agent is registered as %q", domain)))
	default:
		s.errs.responseError(w, r, err)
	}
}
