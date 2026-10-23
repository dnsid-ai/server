package server

import (
	"errors"
	"net/http"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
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

// statusService serves the status document at the status document path
// followed by the agent's name, on GET or HEAD, and answers any other
// method 405 in the error shape. A name the registry does not hold, or
// that is not a name at all, is 404 not_found.
func (s *server) statusService(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, generated.ErrorResponse{Error: codeMethodNotAllowed,
			Message: "the status document is read with GET"})
		return
	}
	if s.deps.Registry == nil {
		responseError(w, r, errNoRegistry)
		return
	}
	fqdn := r.PathValue("fqdn")
	agent, err := s.deps.Registry.Get(r.Context(), fqdn)
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		writeJSON(w, http.StatusNotFound, noAgent(fqdn))
		return
	default:
		responseError(w, r, err)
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
