package scenarios

import (
	"context"
	"net/http"

	"github.com/dnsid-ai/server/conformance"
)

// agentRegister registers a managed agent the way dnsid-go does and reads
// it back. The registry assigns a name under its zone and answers 201
// with the id, domain and the VERIFICATION status. The status route then
// shows the agent in PROVISIONING with a challenge to answer.
func agentRegister() *conformance.Scenario {
	var a *agent
	return &conformance.Scenario{
		ID:    "agent-register",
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
				Name: "status-provisioning",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := a.expectProvisioning(ctx, t)
					return err
				},
			},
			{
				Name: "status-unknown-agent",
				Run: func(ctx context.Context, t *conformance.Target) error {
					path := unknownAgentPath("/status")
					_, err := requestJSON(ctx, t, http.MethodGet, path, nil, nil)
					return expectAPIError(err, "GET "+path, http.StatusNotFound, "")
				},
			},
		},
	}
}
