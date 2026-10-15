package server

import (
	"net/http"

	"github.com/dnsid-ai/server/registry"
)

// handleStatus serves the status document every record's su names, at
// registry.StatusPathPrefix plus the agent's name on the base URL. The
// document is the agent's current specification state, when it last
// changed and, when it is REVOKED, the reason code, in the shape
// dnsid-go's verifier reads. It is spec surface outside /api/v1, so a
// relying party reads it without credentials, and it is served
// uncacheable so a revocation reaches a relying party on its next check.
func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	agent, ok := s.lookupAgent(w, r, r.PathValue("fqdn"))
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, AgentStatus{
		State:            AgentState(agent.State),
		LastTransitionAt: agent.LastTransitionAt,
		RevocationReason: string(agent.RevocationReason),
	})
}

// statusPattern is the mux pattern of the status document.
const statusPattern = "GET " + registry.StatusPathPrefix + "{fqdn}"
