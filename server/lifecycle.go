package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/dnsid-ai/server/registry"
)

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
