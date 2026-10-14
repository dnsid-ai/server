package conformance

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// serverHealth checks the two unauthenticated endpoints every DNSid Server
// serves: GET /health and GET /version. It is the first scenario a target
// meets, so a target that cannot answer it reports PRECONDITION rather
// than FAIL when the problem is reachability.
func serverHealth() *Scenario {
	return &Scenario{
		ID:    "server-health",
		Suite: SuiteCore,
		Tags:  []string{TagRequired},
		Steps: []Step{
			{
				Name: "health-ok",
				Run: func(ctx context.Context, t *Target) error {
					var body struct {
						Status string `json:"status"`
					}
					if err := t.GetJSON(ctx, "/health", http.StatusOK, &body); err != nil {
						return err
					}
					if body.Status != "ok" {
						return fmt.Errorf("GET /health status = %q, want %q", body.Status, "ok")
					}
					return nil
				},
			},
			{
				Name: "version-reported",
				Run: func(ctx context.Context, t *Target) error {
					var body struct {
						Version string `json:"version"`
					}
					if err := t.GetJSON(ctx, "/version", http.StatusOK, &body); err != nil {
						return err
					}
					if body.Version == "" {
						return errors.New("GET /version reported an empty version")
					}
					return nil
				},
			},
		},
	}
}
