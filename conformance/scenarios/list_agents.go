package scenarios

import (
	"context"
	"fmt"
	"net/http"

	"github.com/dnsid-ai/server/conformance"
)

// maxListPages bounds how far the listing is followed before the registry
// is judged to page without end.
const maxListPages = 1000

// listAgentsScenario reads the registry's agents the way dnsid-go's
// ListAgents does. Two agents it registered appear in the listing, which
// might hold agents from earlier runs too, so it is followed page by page
// through next_cursor without a repeat. A page holds at most limit items,
// a limit of one leaves more to read, and a limit below one is refused.
func listAgentsScenario() *conformance.Scenario {
	var a, b *agent
	return &conformance.Scenario{
		ID:    "list-agents",
		Suite: conformance.SuiteCore,
		Tags:  []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "register-two",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if a, err = newAgent(); err != nil {
						return err
					}
					if err := a.register(ctx, t); err != nil {
						return err
					}
					if b, err = newAgent(); err != nil {
						return err
					}
					return b.register(ctx, t)
				},
			},
			{
				Name: "list-finds-both",
				Run: func(ctx context.Context, t *conformance.Target) error {
					const limit = 50
					seen := map[string]bool{}
					cursor := ""
					for range maxListPages {
						page, err := listAgents(ctx, t, limit, cursor)
						if err != nil {
							return err
						}
						if len(page.Agents) > limit {
							return fmt.Errorf("GET /api/v1/agent with limit=%d returned %d agents", limit, len(page.Agents))
						}
						for _, item := range page.Agents {
							if seen[item.Domain] {
								return fmt.Errorf("GET /api/v1/agent: agent %s appears twice while paging; pages must not repeat", item.Domain)
							}
							seen[item.Domain] = true
						}
						if page.NextCursor == "" {
							break
						}
						if len(page.Agents) == 0 {
							return fmt.Errorf("GET /api/v1/agent: an empty page with a next_cursor")
						}
						cursor = page.NextCursor
					}
					for _, want := range []*agent{a, b} {
						if !seen[want.domain] {
							return fmt.Errorf("GET /api/v1/agent: %s was registered but is not listed", want.domain)
						}
					}
					return nil
				},
			},
			{
				Name: "page-size",
				Run: func(ctx context.Context, t *conformance.Target) error {
					page, err := listAgents(ctx, t, 1, "")
					if err != nil {
						return err
					}
					if len(page.Agents) != 1 {
						return fmt.Errorf("GET /api/v1/agent with limit=1 returned %d agents", len(page.Agents))
					}
					if page.NextCursor == "" {
						return fmt.Errorf("GET /api/v1/agent with limit=1 gave no next_cursor although at least two agents exist")
					}
					next, err := listAgents(ctx, t, 1, page.NextCursor)
					if err != nil {
						return err
					}
					if len(next.Agents) != 1 || next.Agents[0].Domain == page.Agents[0].Domain {
						return fmt.Errorf("GET /api/v1/agent following the cursor returned %+v after %s", next.Agents, page.Agents[0].Domain)
					}
					return nil
				},
			},
			{
				Name: "limit-below-one",
				Run: func(ctx context.Context, t *conformance.Target) error {
					for _, limit := range []string{"0", "-1", "ten"} {
						path := "/api/v1/agent?limit=" + limit
						_, err := requestJSON(ctx, t, http.MethodGet, path, nil, nil)
						if err := expectAPIError(err, "GET "+path, http.StatusBadRequest, ""); err != nil {
							return err
						}
					}
					return nil
				},
			},
		},
	}
}
