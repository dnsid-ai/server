package scenarios

import (
	"context"
	"fmt"
	"net/http"

	"github.com/dnsid-ai/server/conformance"
)

// eventIssuance is the draft's name for the event that binds the
// operational key to the name, which a registry records when the agent
// becomes ACTIVE.
const eventIssuance = "ISSUANCE"

// agentEvents reads an agent's history the way dnsid-go's GetAgentEvents
// does. Registration leaves at least one event and activation leaves an
// ISSUANCE event as the newest. The list is newest first, and limit and
// cursor page through it without gaps or repeats. Around that it checks
// the refusals: a limit below one, a cursor the registry never handed
// out, and an agent that does not exist.
func agentEvents() *conformance.Scenario {
	var a *agent
	var all []agentEvent
	return &conformance.Scenario{
		ID:    "agent-events",
		Suite: conformance.SuiteCore,
		Tags:  []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "register",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if a, err = newAgent(); err != nil {
						return err
					}
					return a.register(ctx, t)
				},
			},
			{
				Name: "events-after-register",
				Run: func(ctx context.Context, t *conformance.Target) error {
					page, err := a.events(ctx, t, 0, "")
					if err != nil {
						return err
					}
					if len(page.Events) == 0 {
						return fmt.Errorf("GET %s: no events after registration; every transition records one", a.path("/events"))
					}
					return nil
				},
			},
			{
				Name: "activate",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if err := a.answerChallenge(ctx, t); err != nil {
						return err
					}
					return a.expectReady(ctx, t)
				},
			},
			{
				Name: "events-issuance",
				Run: func(ctx context.Context, t *conformance.Target) error {
					page, err := a.events(ctx, t, 0, "")
					if err != nil {
						return err
					}
					if len(page.Events) < 2 {
						return fmt.Errorf("GET %s: %d events after activation, want the registration and the issuance", a.path("/events"), len(page.Events))
					}
					if page.Events[0].EventType != eventIssuance {
						return fmt.Errorf("GET %s: newest event is %q, want %s after the challenge was accepted", a.path("/events"), page.Events[0].EventType, eventIssuance)
					}
					if page.NextCursor != "" {
						return fmt.Errorf("GET %s: next_cursor %q on a page that holds every event", a.path("/events"), page.NextCursor)
					}
					all = page.Events
					return nil
				},
			},
			{
				Name: "page",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var got []agentEvent
					cursor := ""
					for range len(all) + 1 {
						page, err := a.events(ctx, t, 1, cursor)
						if err != nil {
							return err
						}
						if len(page.Events) != 1 {
							return fmt.Errorf("GET %s with limit=1 returned %d events", a.path("/events"), len(page.Events))
						}
						got = append(got, page.Events[0])
						if page.NextCursor == "" {
							break
						}
						cursor = page.NextCursor
					}
					if len(got) != len(all) {
						return fmt.Errorf("paging with limit=1 visited %d events, want the %d one page held", len(got), len(all))
					}
					for i := range all {
						if got[i].ID != all[i].ID {
							return fmt.Errorf("page %d returned event %q, want %q: paging must give the same order with no gaps or repeats", i, got[i].ID, all[i].ID)
						}
					}
					return nil
				},
			},
			{
				Name: "limit-below-one",
				Run: func(ctx context.Context, t *conformance.Target) error {
					for _, limit := range []string{"0", "-1", "ten"} {
						path := a.path("/events") + "?limit=" + limit
						_, err := requestJSON(ctx, t, http.MethodGet, path, nil, nil)
						if err := expectAPIError(err, "GET "+path, http.StatusBadRequest, ""); err != nil {
							return err
						}
					}
					return nil
				},
			},
			{
				Name: "unknown-cursor",
				Run: func(ctx context.Context, t *conformance.Target) error {
					path := a.path("/events") + "?cursor=not-a-cursor"
					_, err := requestJSON(ctx, t, http.MethodGet, path, nil, nil)
					return expectAPIError(err, "GET "+path, http.StatusBadRequest, "")
				},
			},
			{
				Name: "unknown-agent",
				Run: func(ctx context.Context, t *conformance.Target) error {
					path := unknownAgentPath("/events")
					_, err := requestJSON(ctx, t, http.MethodGet, path, nil, nil)
					return expectAPIError(err, "GET "+path, http.StatusNotFound, "")
				},
			},
		},
	}
}
