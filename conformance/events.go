package conformance

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// agentEventsPath is the reference API's events route for an agent, with the
// limit as a query parameter when one is given.
func agentEventsPath(fqdn string, limit *int) string {
	path := "/api/v1/agent/" + url.PathEscape(fqdn) + "/events"
	if limit != nil {
		path += "?limit=" + strconv.Itoa(*limit)
	}
	return path
}

func (w *world) readOwnEvents(ctx context.Context) error {
	return w.readEvents(ctx, w.agent.domain)
}

func (w *world) readOwnEventsWithLimit(ctx context.Context, limit int) error {
	path := agentEventsPath(w.agent.domain, &limit)
	status, header, raw, err := TargetFrom(ctx).Get(ctx, path)
	return w.sent("GET "+path, status, header, raw, err)
}

func (w *world) readEvents(ctx context.Context, fqdn string) error {
	path := agentEventsPath(fqdn, nil)
	status, header, raw, err := TargetFrom(ctx).Get(ctx, path)
	return w.sent("GET "+path, status, header, raw, err)
}

// event is one entry of the events list as dnsid-go's AgentEvent reads
// it: the fields the runner checks.
type event struct {
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	EventType string    `json:"event_type"`
	CreatedAt time.Time `json:"created_at"`
}

// answersCreatedEvent checks the events list as eventList reads it and
// that one event is the agent's CREATED event.
func (w *world) answersCreatedEvent(want int) error {
	events, err := w.eventList(want)
	if err != nil {
		return err
	}
	for _, e := range events {
		if e.EventType == "CREATED" {
			return nil
		}
	}
	return fmt.Errorf("%s returned %d events and none of type CREATED", w.what, len(events))
}

// answersEventCount checks the events list as eventList reads it and
// that it holds exactly n events.
func (w *world) answersEventCount(want, n int) error {
	events, err := w.eventList(want)
	if err != nil {
		return err
	}
	if len(events) != n {
		return fmt.Errorf("%s returned %d events, want exactly %d", w.what, len(events), n)
	}
	return nil
}

// eventList checks the events list the way dnsid-go reads one and
// returns it: the status is want, the body is JSON with an events list,
// each event has an id, names the agent as registered, has an event type
// and a created_at that is not in the future, and the list is oldest
// first.
func (w *world) eventList(want int) ([]event, error) {
	if err := w.answers(want); err != nil {
		return nil, err
	}
	if w.bodyErr != nil {
		return nil, fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	raw, ok := w.body["events"]
	if !ok {
		return nil, fmt.Errorf("%s returned no events list", w.what)
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s returned events that is not a list", w.what)
	}
	events := make([]event, 0, len(items))
	now := time.Now()
	for i, item := range items {
		fields, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s returned event %d that is not an object", w.what, i)
		}
		e := event{}
		e.ID, _ = fields["id"].(string)
		e.AgentID, _ = fields["agent_id"].(string)
		e.EventType, _ = fields["event_type"].(string)
		createdAt, _ := fields["created_at"].(string)
		if e.ID == "" {
			return nil, fmt.Errorf("%s returned event %d with no id", w.what, i)
		}
		if e.AgentID == "" {
			return nil, fmt.Errorf("%s returned event %s with no agent_id", w.what, e.ID)
		}
		if e.AgentID != w.agent.id {
			return nil, fmt.Errorf("%s returned event %s with agent_id %q, want %q as registered", w.what, e.ID, e.AgentID, w.agent.id)
		}
		if e.EventType == "" {
			return nil, fmt.Errorf("%s returned event %s with no event_type", w.what, e.ID)
		}
		var err error
		if e.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt); err != nil {
			return nil, fmt.Errorf("%s returned event %s with created_at %q, which is not an RFC 3339 time", w.what, e.ID, createdAt)
		}
		if e.CreatedAt.After(now) {
			return nil, fmt.Errorf("%s returned event %s with created_at %s, which is in the future", w.what, e.ID, e.CreatedAt.Format(time.RFC3339))
		}
		if i > 0 && e.CreatedAt.Before(events[i-1].CreatedAt) {
			return nil, fmt.Errorf("%s returned event %s before event %s, want oldest first", w.what, events[i-1].ID, e.ID)
		}
		events = append(events, e)
	}
	return events, nil
}
