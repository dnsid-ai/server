package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/dnsid-ai/server/registry"
)

// revocationReason maps the SDK's revoke reasons onto the draft's
// REVOCATION codes the registry records: a compromised key is
// keyCompromise, and an owner asking for the end of the agent is
// cessationOfOperation.
func revocationReason(reason RevokeAgentRequestReason) (registry.RevocationReason, bool) {
	switch reason {
	case KeyCompromise:
		return registry.ReasonKeyCompromise, true
	case OwnerRequest:
		return registry.ReasonCessationOfOperation, true
	default:
		return "", false
	}
}

// transitionCode names the state that refused a lifecycle move: a
// terminal state by its name, and otherwise by the state the move wanted.
// Every refusal is 409.
func transitionCode(err error) string {
	var te *registry.TransitionError
	if !errors.As(err, &te) {
		return codeAgentNotProvisioning
	}
	switch {
	case te.From == registry.StateRevoked:
		return codeAgentRevoked
	case te.From == registry.StateRetired:
		return codeAgentRetired
	case te.To == registry.StateRetired:
		return codeAgentNotActive
	default:
		return codeAgentNotProvisioning
	}
}

// writeLifecycleError answers a refused revoke, cancel or retire.
func writeLifecycleError(w http.ResponseWriter, fqdn string, err error) {
	switch {
	case errors.Is(err, registry.ErrNotFound):
		writeError(w, http.StatusNotFound, codeAgentNotFound, "no agent named "+fqdn)
	case errors.Is(err, registry.ErrTransition):
		writeError(w, http.StatusConflict, transitionCode(err), err.Error())
	default:
		writeError(w, http.StatusInternalServerError, codeInternal, "changing the agent's state failed")
	}
}

// RevokeAgent implements ServerInterface: POST /api/v1/agent/{fqdn}/revoke.
// The SDK's reason is mapped onto the draft's code, the registry revokes
// the agent from any non-terminal state, and the answer is the SDK's
// LifecycleResponse with the specification state as status. A revoked or
// retired agent is 409 with the state's own code.
func (s *server) RevokeAgent(w http.ResponseWriter, r *http.Request, fqdn FQDN) {
	var req RevokeAgentJSONRequestBody
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}
	reason, ok := revocationReason(req.Reason)
	if !ok {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "reason must be "+string(OwnerRequest)+" or "+string(KeyCompromise))
		return
	}
	if req.AgentID != "" && !sameName(req.AgentID, fqdn) {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "agent_id "+req.AgentID+" is not the agent in the path")
		return
	}
	agent, err := s.registry.Revoke(r.Context(), fqdn, reason, actor(r))
	if err != nil {
		writeLifecycleError(w, fqdn, err)
		return
	}
	writeJSON(w, http.StatusOK, LifecycleResponse{
		ID:         agent.FQDN,
		Status:     statusName(agent.State),
		StatusNote: "revoked: " + string(agent.RevocationReason),
	})
}

// CancelAgent implements ServerInterface: POST /api/v1/agent/{fqdn}/cancel.
// A registration that has not completed is ended as a revocation with
// reason cessationOfOperation, since the specification has no cancelled
// state; the challenge can no longer be answered. An agent past
// PROVISIONING is 409.
func (s *server) CancelAgent(w http.ResponseWriter, r *http.Request, fqdn FQDN) {
	agent, err := s.registry.Cancel(r.Context(), fqdn, actor(r))
	if err != nil {
		writeLifecycleError(w, fqdn, err)
		return
	}
	writeJSON(w, http.StatusOK, LifecycleResponse{
		ID:         agent.FQDN,
		Status:     statusName(agent.State),
		StatusNote: "registration cancelled; revoked: " + string(agent.RevocationReason),
	})
}

// Page sizes for the list routes. A caller that sends no limit gets
// defaultPageSize; one that asks for more than maxPageSize gets that many.
const (
	defaultPageSize = 50
	maxPageSize     = 200
)

// actor names the request's principal for the event a transition records.
// Every route under /api/v1 has one; an empty name means none was set.
func actor(r *http.Request) string {
	p, _ := PrincipalFrom(r.Context())
	return p.Name
}

// pageLimit turns the limit parameter into the page size. The generated
// wrapper leaves limit at zero when the query has none, so the query is
// consulted to tell "absent" from "0", which the document forbids.
func pageLimit(r *http.Request, limit int) (int, bool) {
	if r.URL.Query().Has("limit") && limit < 1 {
		return 0, false
	}
	if limit < 1 {
		return defaultPageSize, true
	}
	return min(limit, maxPageSize), true
}

// eventCursor decodes an events cursor, which is the id of the last event
// of the previous page. Empty means the first page.
func eventCursor(cursor string) (int64, bool) {
	if cursor == "" {
		return 0, true
	}
	before, err := strconv.ParseInt(cursor, 10, 64)
	if err != nil || before < 1 {
		return 0, false
	}
	return before, true
}

// eventID is an event's id on the wire: its store sequence number, which
// is also the cursor a page after it is read with.
func eventID(e *registry.Event) string { return strconv.FormatInt(e.Seq, 10) }

// agentEvent renders an event in dnsid-go's AgentEvent shape. The
// transition's states travel in details, with the reason of a revocation.
func agentEvent(e *registry.Event) AgentEvent {
	details := map[string]any{"from": string(e.From), "to": string(e.To)}
	if e.Reason != "" {
		details["reason"] = string(e.Reason)
	}
	return AgentEvent{
		ID:        eventID(e),
		AgentID:   e.FQDN,
		EventType: string(e.Type),
		CreatedAt: e.At,
		ActorID:   e.Actor,
		Details:   details,
	}
}

// RetireAgent implements ServerInterface: POST /api/v1/agent/{fqdn}/retire.
// An ACTIVE agent is ended in good standing: RETIRED, its key still
// served, a RETIREMENT recorded. Retiring a retired agent answers the
// same 200 and changes nothing, so a retry is safe. The body is the
// SDK's, agent_id naming the agent in the path; an empty body is accepted
// too, since there is nothing else to say.
func (s *server) RetireAgent(w http.ResponseWriter, r *http.Request, fqdn FQDN) {
	var req RetireAgentJSONRequestBody
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, codeInvalidRequest, err.Error())
			return
		}
	}
	if req.AgentID != "" && !sameName(req.AgentID, fqdn) {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "agent_id "+req.AgentID+" is not the agent in the path")
		return
	}
	agent, err := s.registry.Retire(r.Context(), fqdn, actor(r))
	if err != nil {
		writeLifecycleError(w, fqdn, err)
		return
	}
	writeJSON(w, http.StatusOK, LifecycleResponse{
		ID:         agent.FQDN,
		Status:     statusName(agent.State),
		StatusNote: "retired; the operational key stays published",
	})
}

// agentListItem renders an agent in dnsid-go's AgentListItem shape.
func agentListItem(a *registry.Agent) AgentListItem {
	return AgentListItem{
		ID:            a.FQDN,
		Domain:        a.FQDN,
		DomainDisplay: a.FQDN,
		Environment:   defaultEnvironment,
		Status:        statusName(a.State),
		CreatedAt:     a.CreatedAt,
		UpdatedAt:     a.UpdatedAt,
	}
}

// ListAgents implements ServerInterface: GET /api/v1/agent, one page of
// every agent ordered by name. The cursor is the name of the last agent
// of the previous page, so a page is one indexed read whatever the
// store's size; a cursor that names no agent is harmless and pages on
// from where it sorts.
func (s *server) ListAgents(w http.ResponseWriter, r *http.Request, params ListAgentsParams) {
	limit, ok := pageLimit(r, params.Limit)
	if !ok {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "limit must be at least 1")
		return
	}
	agents, err := s.registry.List(r.Context(), params.Cursor, limit+1)
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "listing the agents failed")
		return
	}
	resp := AgentListResponse{Agents: make([]AgentListItem, 0, min(len(agents), limit))}
	for _, a := range agents[:min(len(agents), limit)] {
		resp.Agents = append(resp.Agents, agentListItem(a))
	}
	if len(agents) > limit {
		resp.NextCursor = agents[limit-1].FQDN
	}
	writeJSON(w, http.StatusOK, resp)
}

// ListAgentEvents implements ServerInterface: GET /api/v1/agent/{fqdn}/events,
// one page of the agent's history, newest first. The registry is asked
// for one event more than the page holds, which is how the handler knows
// whether to hand out a next_cursor.
func (s *server) ListAgentEvents(w http.ResponseWriter, r *http.Request, fqdn FQDN, params ListAgentEventsParams) {
	limit, ok := pageLimit(r, params.Limit)
	if !ok {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "limit must be at least 1")
		return
	}
	before, ok := eventCursor(params.Cursor)
	if !ok {
		writeError(w, http.StatusBadRequest, codeInvalidCursor, "cursor "+strconv.Quote(params.Cursor)+" is not one this server handed out")
		return
	}
	events, err := s.registry.Events(r.Context(), fqdn, before, limit+1)
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrNotFound):
		writeError(w, http.StatusNotFound, codeAgentNotFound, "no agent named "+fqdn)
		return
	default:
		writeError(w, http.StatusInternalServerError, codeInternal, "reading the agent's events failed")
		return
	}
	resp := EventListResponse{Events: make([]AgentEvent, 0, min(len(events), limit))}
	for _, e := range events[:min(len(events), limit)] {
		resp.Events = append(resp.Events, agentEvent(e))
	}
	if len(events) > limit {
		resp.NextCursor = eventID(events[limit-1])
	}
	writeJSON(w, http.StatusOK, resp)
}
