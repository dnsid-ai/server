package scenarios

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/dnsid-ai/server/conformance"
)

// reasonPolicyViolation is the REVOCATION reason a rejected registration
// carries: the specification has no rejected state, so a rejected agent
// is REVOKED for breaking the entity's policy.
const reasonPolicyViolation = "policyViolation"

// lifecycleResponse is the scenarios' view of a lifecycle answer.
type lifecycleResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// rejectPath is the agent's reject route.
func (a *agent) rejectPath() string {
	return "/api/v1/agent/" + url.PathEscape(a.domain) + "/reject"
}

// reject asks the registry to reject the agent and returns the answer
// and its status.
func (a *agent) reject(ctx context.Context, t *conformance.Target) (*lifecycleResponse, int, error) {
	var resp lifecycleResponse
	status, err := requestJSON(ctx, t, http.MethodPost, a.rejectPath(), nil, &resp)
	if err != nil {
		return nil, status, err
	}
	return &resp, status, nil
}

// activate answers the agent's challenge so it is ACTIVE.
func (a *agent) activate(ctx context.Context, t *conformance.Target) error {
	detail, err := a.expectProvisioning(ctx, t)
	if err != nil {
		return err
	}
	signature, err := a.sign(detail.Challenge)
	if err != nil {
		return err
	}
	if _, err := a.submitChallenge(ctx, t, detail.Challenge, signature); err != nil {
		return fmt.Errorf("POST %s: %w", a.challengePath(), err)
	}
	return nil
}

// agentReject is an admin turning away a registration that has not
// answered its challenge. The agent becomes REVOKED with the reason
// policyViolation. A second reject and a reject of an ACTIVE agent are
// refused as conflicts, and an unknown agent is 404.
func agentReject() *conformance.Scenario {
	var a *agent
	return &conformance.Scenario{
		ID:    "agent-reject",
		Suite: conformance.SuiteAuth,
		Tags:  []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "register",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if err := requireAPIKey(t); err != nil {
						return err
					}
					var err error
					if a, err = newAgent(); err != nil {
						return err
					}
					return a.register(ctx, t)
				},
			},
			{
				Name: "reject",
				Run: func(ctx context.Context, t *conformance.Target) error {
					resp, status, err := a.reject(ctx, t)
					if err != nil {
						return fmt.Errorf("POST %s: %w", a.rejectPath(), err)
					}
					switch {
					case status != http.StatusOK:
						return fmt.Errorf("POST %s returned %d, want 200", a.rejectPath(), status)
					case resp.ID != a.id:
						return fmt.Errorf("POST %s returned id %q, want %q", a.rejectPath(), resp.ID, a.id)
					case resp.Status != "REVOKED":
						return fmt.Errorf("POST %s returned status %q, want REVOKED", a.rejectPath(), resp.Status)
					}
					return nil
				},
			},
			{
				Name: "status-revoked",
				Run: func(ctx context.Context, t *conformance.Target) error {
					detail, err := a.status(ctx, t)
					if err != nil {
						return err
					}
					switch {
					case detail.Status != "REVOKED":
						return fmt.Errorf("GET %s: status = %q, want REVOKED after reject", a.statusPath(), detail.Status)
					case detail.ProtocolStatus.State != "REVOKED":
						return fmt.Errorf("GET %s: protocolStatus.state = %q, want REVOKED", a.statusPath(), detail.ProtocolStatus.State)
					case detail.ProtocolStatus.RevocationReason != reasonPolicyViolation:
						return fmt.Errorf("GET %s: protocolStatus.revocationReason = %q, want %q", a.statusPath(), detail.ProtocolStatus.RevocationReason, reasonPolicyViolation)
					case detail.Challenge != "":
						return fmt.Errorf("GET %s: a rejected agent still has a challenge to answer", a.statusPath())
					}
					return nil
				},
			},
			{
				Name: "reject-again",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, _, err := a.reject(ctx, t)
					return expectAPIError(err, "POST "+a.rejectPath()+" on a rejected agent", http.StatusConflict, "")
				},
			},
			{
				Name: "reject-active-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					active, err := newAgent()
					if err != nil {
						return err
					}
					if err := active.register(ctx, t); err != nil {
						return err
					}
					if err := active.activate(ctx, t); err != nil {
						return err
					}
					_, _, err = active.reject(ctx, t)
					if err := expectAPIError(err, "POST "+active.rejectPath()+" on an ACTIVE agent", http.StatusConflict, ""); err != nil {
						return err
					}
					return active.expectReady(ctx, t)
				},
			},
			{
				Name: "reject-unknown",
				Run: func(ctx context.Context, t *conformance.Target) error {
					path := unknownAgentPath("/reject")
					_, err := requestJSON(ctx, t, http.MethodPost, path, nil, nil)
					return expectAPIError(err, "POST "+path, http.StatusNotFound, "")
				},
			},
		},
	}
}
