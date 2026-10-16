package scenarios

import (
	"context"
	"fmt"
	"net/http"

	"github.com/dnsid-ai/server/conformance"
)

// agentChallenge proves possession of the operational key the way dnsid-go
// does: register, read the nonce from the status route, sign it, submit
// it, and see the agent become READY. Around the right answer it checks
// the refusals a registry must give. Those are an answer without the
// nonce, a signature by another key, a replay of the accepted answer, and
// an answer for an agent that does not exist.
func agentChallenge() *conformance.Scenario {
	var a *agent
	var nonce, signature string
	return &conformance.Scenario{
		ID:    "agent-challenge",
		Suite: conformance.SuiteCore,
		Tags:  []string{conformance.TagRequired, "security"},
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
				Name: "fetch-challenge",
				Run: func(ctx context.Context, t *conformance.Target) error {
					detail, err := a.expectProvisioning(ctx, t)
					if err != nil {
						return err
					}
					nonce = detail.Challenge
					signature, err = a.sign(nonce)
					return err
				},
			},
			{
				Name: "nonce-withheld",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := a.submitChallenge(ctx, t, "", signature)
					if err := expectAPIError(err, "POST "+a.challengePath()+" without a nonce", http.StatusBadRequest, ""); err != nil {
						return err
					}
					_, err = a.expectProvisioning(ctx, t)
					return err
				},
			},
			{
				Name: "wrong-signature",
				Run: func(ctx context.Context, t *conformance.Target) error {
					other, err := newAgent()
					if err != nil {
						return err
					}
					forged, err := other.sign(nonce)
					if err != nil {
						return err
					}
					_, err = a.submitChallenge(ctx, t, nonce, forged)
					if err := expectAPIError(err, "POST "+a.challengePath()+" signed by another key", http.StatusBadRequest, ""); err != nil {
						return err
					}
					_, err = a.expectProvisioning(ctx, t)
					return err
				},
			},
			{
				Name: "answer",
				Run: func(ctx context.Context, t *conformance.Target) error {
					status, err := a.submitChallenge(ctx, t, nonce, signature)
					if err != nil {
						return fmt.Errorf("POST %s with the right answer: %w", a.challengePath(), err)
					}
					if status != http.StatusAccepted {
						return fmt.Errorf("POST %s returned %d, want 202", a.challengePath(), status)
					}
					return nil
				},
			},
			{
				Name: "status-ready",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return a.expectReady(ctx, t)
				},
			},
			{
				Name: "replay",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := a.submitChallenge(ctx, t, nonce, signature)
					if err := expectAPIError(err, "POST "+a.challengePath()+" replaying the accepted answer", http.StatusConflict, ""); err != nil {
						return err
					}
					return a.expectReady(ctx, t)
				},
			},
			{
				Name: "unknown-agent",
				Run: func(ctx context.Context, t *conformance.Target) error {
					path := unknownAgentPath("/challenge")
					_, err := requestJSON(ctx, t, http.MethodPost, path, map[string]string{"nonce": nonce, "signature": signature}, nil)
					return expectAPIError(err, "POST "+path, http.StatusNotFound, "")
				},
			},
		},
	}
}
