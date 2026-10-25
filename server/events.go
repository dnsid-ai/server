package server

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// codeInvalidCursor is the code for an events cursor that is not one this
// server answered.
const codeInvalidCursor = "invalid_cursor"

// defaultEventsLimit is the page size of the events route when the
// request names none, which api/openapi.yaml declares as the default.
const defaultEventsLimit = 100

// GetAgentEvents answers GET /api/v1/agent/{fqdn}/events with one page
// of the agent's events, oldest first. The document bounds the limit, so
// the handler checks only the cursor, which is this server's own: a
// cursor that does not decode is 400 invalid_cursor. A name the registry
// does not hold, or that is not a name at all, is 404 not_found.
func (s *server) GetAgentEvents(ctx context.Context, req generated.GetAgentEventsRequestObject) (generated.GetAgentEventsResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	limit := defaultEventsLimit
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	var after int64
	if req.Params.Cursor != nil {
		var err error
		if after, err = decodeCursor(*req.Params.Cursor); err != nil {
			return generated.GetAgentEvents400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse{
				Error: codeInvalidCursor, Message: "cursor is not one this server answered; page from the start or send a next_cursor as received"}}, nil
		}
	}
	// One more than the page says whether a next page exists.
	events, err := s.deps.Registry.Events(ctx, req.Fqdn, after, limit+1)
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.GetAgentEvents404JSONResponse{NotFoundJSONResponse: noAgent(req.Fqdn)}, nil
	default:
		return nil, err
	}
	page := generated.GetAgentEvents200JSONResponse{Events: make([]generated.AgentEvent, 0, min(len(events), limit))}
	if len(events) > limit {
		events = events[:limit]
		cursor := encodeCursor(events[limit-1].Sequence)
		page.NextCursor = &cursor
	}
	for _, e := range events {
		page.Events = append(page.Events, agentEvent(e))
	}
	return page, nil
}

// agentEvent is an event in the contract's AgentEvent shape: the sequence
// number as the id, the agent's name, the transition time, and the event
// type as eventType names it. actor_id is absent, since the server has no
// caller identity yet, and details is absent, since the revocation
// reason is on the status route.
func agentEvent(e *registry.Event) generated.AgentEvent {
	return generated.AgentEvent{
		Id:        strconv.FormatInt(e.Sequence, 10),
		AgentId:   e.FQDN,
		EventType: eventType(e),
		CreatedAt: e.At,
	}
}

// encodeCursor is the cursor for the page after the event with the given
// sequence number: the number in decimal as base64url text, opaque to the
// client.
func encodeCursor(sequence int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(sequence, 10)))
}

// decodeCursor reads a cursor encodeCursor made. It returns an error for
// anything else, including a sequence number no event can have.
func decodeCursor(cursor string) (int64, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, err
	}
	sequence, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return 0, err
	}
	if sequence <= 0 {
		return 0, errors.New("cursor names no event")
	}
	return sequence, nil
}
