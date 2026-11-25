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
	"net/http"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/registry"
)

// The Cache-Control a relying party gets with the status document: none
// while the agent is in motion, five minutes once it is settled.
const (
	statusMovingCacheControl  = "no-store"
	statusSettledCacheControl = "public, max-age=300"
)

// statusDocument is the su document as dnsid-go's AgentStatus reads it:
// the spec state, when it was last set, and the reason code when the
// agent is REVOKED.
type statusDocument struct {
	State            dnsidlog.AgentState `json:"state"`
	LastTransitionAt time.Time           `json:"lastTransitionAt"`
	RevocationReason string              `json:"revocationReason,omitempty"`
}

// statusService answers GET /.well-known/dnsid/status/{fqdn} with the
// agent's status document, and any other method 405 in the error shape.
// A name the registry does not hold, or that is not a name at all, is 404
// not_found.
func (s *server) statusService(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, s.codes.body(keyMethodNotAllowed,
			"the status document is read with GET"))
		return
	}
	if s.deps.Registry == nil {
		s.codes.responseError(w, r, errNoRegistry)
		return
	}
	fqdn := r.PathValue("fqdn")
	agent, err := s.deps.Registry.Get(r.Context(), fqdn)
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		writeJSON(w, http.StatusNotFound, s.noAgent(fqdn))
		return
	default:
		s.codes.responseError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", statusCacheControl(agent.State))
	writeJSON(w, http.StatusOK, statusDocument{
		State:            agent.State,
		LastTransitionAt: agent.LastTransitionAt,
		RevocationReason: agent.RevocationReason,
	})
}

// statusCacheControl is the Cache-Control for an agent in state: no-store
// while a transition is expected (PENDING, PROVISIONING, VERIFYING) and
// cacheable for five minutes once it is settled (ACTIVE, RETIRED, REVOKED).
func statusCacheControl(state dnsidlog.AgentState) string {
	switch state {
	case dnsidlog.AgentStateActive, dnsidlog.AgentStateRetired, dnsidlog.AgentStateRevoked:
		return statusSettledCacheControl
	default:
		return statusMovingCacheControl
	}
}
