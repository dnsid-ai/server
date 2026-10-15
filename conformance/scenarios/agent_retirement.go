package scenarios

import (
	"context"
	"fmt"
	"mime"
	"net/http"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/conformance"
)

// eventRetirement is the draft's name for the event a registry records
// when it retires an agent.
const eventRetirement = "RETIREMENT"

// agentRetirement ends an agent in good standing the way dnsid-go's
// RetireAgent does and checks what a relying party then sees. The agent
// is RETIRED with no revocation reason, retiring it again changes
// nothing, and it can no longer be revoked or cancelled. Its operational
// key is still served, since what it signed stays verifiable. The history
// records one RETIREMENT and the transparency log holds the registry's one
// RETIREMENT entry after the ISSUANCE. An agent that never answered its
// challenge, or one already revoked, cannot be retired.
func agentRetirement() *conformance.Scenario {
	var a, unverified, revoked *agent
	var retiredAt time.Time
	return &conformance.Scenario{
		ID:    "agent-retirement",
		Suite: conformance.SuiteLifecycle,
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
				Name: "answer-challenge",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if err := a.answerChallenge(ctx, t); err != nil {
						return err
					}
					return a.expectReady(ctx, t)
				},
			},
			{
				Name: "log-issuance",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, _, err := a.logIssuance(ctx, t)
					return err
				},
			},
			{
				Name: "retire",
				Run: func(ctx context.Context, t *conformance.Target) error {
					res, err := a.retire(ctx, t)
					if err != nil {
						return err
					}
					if res.Status != stateRetired {
						return fmt.Errorf("POST %s: status = %q, want %s", a.path("/retire"), res.Status, stateRetired)
					}
					return nil
				},
			},
			{
				Name: "status-retired",
				Run: func(ctx context.Context, t *conformance.Target) error {
					detail, err := a.expectRetired(ctx, t)
					if err != nil {
						return err
					}
					retiredAt = detail.ProtocolStatus.LastTransitionAt
					return nil
				},
			},
			{
				Name: "retire-again",
				Run: func(ctx context.Context, t *conformance.Target) error {
					res, err := a.retire(ctx, t)
					if err != nil {
						return fmt.Errorf("retiring a retired agent must be accepted: %w", err)
					}
					if res.Status != stateRetired {
						return fmt.Errorf("POST %s again: status = %q, want %s", a.path("/retire"), res.Status, stateRetired)
					}
					detail, err := a.expectRetired(ctx, t)
					if err != nil {
						return err
					}
					if !detail.ProtocolStatus.LastTransitionAt.Equal(retiredAt) {
						return fmt.Errorf("GET %s: lastTransitionAt moved from %s to %s on a second retirement; it must be idempotent", a.statusPath(), retiredAt.Format(time.RFC3339Nano), detail.ProtocolStatus.LastTransitionAt.Format(time.RFC3339Nano))
					}
					return nil
				},
			},
			{
				Name: "revoke-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := a.revoke(ctx, t, revokeReasonKeyCompromise)
					if err := expectAPIError(err, "POST "+a.path("/revoke")+" on a retired agent", http.StatusConflict, ""); err != nil {
						return err
					}
					_, err = a.expectRetired(ctx, t)
					return err
				},
			},
			{
				Name: "cancel-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := a.cancel(ctx, t)
					if err := expectAPIError(err, "POST "+a.path("/cancel")+" on a retired agent", http.StatusConflict, ""); err != nil {
						return err
					}
					_, err = a.expectRetired(ctx, t)
					return err
				},
			},
			{
				Name: "jwks-still-served",
				Run: func(ctx context.Context, t *conformance.Target) error {
					ku, err := a.kuURL(ctx, t)
					if err != nil {
						return err
					}
					resp, err := t.GetHosted(ctx, ku.Host, ku.RequestURI())
					if err != nil {
						return err
					}
					if resp.Status != http.StatusOK {
						return fmt.Errorf("GET %s on host %s returned %d, want 200: a retired agent's key stays published", ku.RequestURI(), ku.Host, resp.Status)
					}
					if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
						return fmt.Errorf("GET %s on host %s: Content-Type = %q, want application/json", ku.RequestURI(), ku.Host, resp.Header.Get("Content-Type"))
					}
					set, err := dnsid.ParseJWKS(resp.Body)
					if err != nil {
						return fmt.Errorf("GET %s on host %s: body is not a JWKS a relying party accepts: %w", ku.RequestURI(), ku.Host, err)
					}
					if _, err := set.CurrentOperationalSigningKey(dnsid.DefaultPublishProfile); err != nil {
						return fmt.Errorf("the JWKS at %s does not serve one current operational key: %w", ku, err)
					}
					return nil
				},
			},
			{
				Name: "events-retirement",
				Run: func(ctx context.Context, t *conformance.Target) error {
					page, err := a.events(ctx, t, 2, "")
					if err != nil {
						return err
					}
					if len(page.Events) < 2 {
						return fmt.Errorf("GET %s: %d events, want the retirement above the issuance", a.path("/events"), len(page.Events))
					}
					if page.Events[0].EventType != eventRetirement {
						return fmt.Errorf("GET %s: newest event = %q, want %s", a.path("/events"), page.Events[0].EventType, eventRetirement)
					}
					if page.Events[1].EventType == eventRetirement {
						return fmt.Errorf("GET %s: two %s events; a second retirement must record nothing", a.path("/events"), eventRetirement)
					}
					return nil
				},
			},
			{
				Name: "log-retirement-entry",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return a.expectEnded(ctx, t, 2, dnsidlog.LogEventRetirement, "")
				},
			},
			{
				Name: "retire-unverified-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if unverified, err = newAgent(); err != nil {
						return err
					}
					if err := unverified.register(ctx, t); err != nil {
						return err
					}
					_, err = unverified.retire(ctx, t)
					if err := expectAPIError(err, "POST "+unverified.path("/retire")+" on an agent that never answered its challenge", http.StatusConflict, ""); err != nil {
						return err
					}
					_, err = unverified.expectProvisioning(ctx, t)
					return err
				},
			},
			{
				Name: "retire-revoked-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if revoked, err = newAgent(); err != nil {
						return err
					}
					if err := revoked.register(ctx, t); err != nil {
						return err
					}
					if _, err := revoked.cancel(ctx, t); err != nil {
						return err
					}
					_, err = revoked.retire(ctx, t)
					if err := expectAPIError(err, "POST "+revoked.path("/retire")+" on a revoked agent", http.StatusConflict, ""); err != nil {
						return err
					}
					return revoked.expectRevoked(ctx, t, reasonCessationOfOperation)
				},
			},
			{
				Name: "unknown-agent",
				Run: func(ctx context.Context, t *conformance.Target) error {
					path := unknownAgentPath("/retire")
					_, err := requestJSON(ctx, t, http.MethodPost, path, map[string]string{}, nil)
					return expectAPIError(err, "POST "+path, http.StatusNotFound, "")
				},
			},
		},
	}
}
